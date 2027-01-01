// Copyright 2015 Matthew Holt
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package certmagic

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestGetCertificate(t *testing.T) {
	c := &Cache{
		cache:      make(map[string]Certificate),
		cacheIndex: make(map[string][]string),
		logger:     defaultTestLogger,
	}
	cfg := &Config{Logger: defaultTestLogger, certCache: c}

	// create a test connection for conn.LocalAddr()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	conn, _ := net.Dial("tcp", l.Addr().String())
	if conn == nil {
		t.Errorf("failed to create a test connection")
	}
	defer conn.Close()

	hello := &tls.ClientHelloInfo{ServerName: "example.com", Conn: conn}
	helloSub := &tls.ClientHelloInfo{ServerName: "sub.example.com", Conn: conn}
	helloNoSNI := &tls.ClientHelloInfo{Conn: conn}
	helloNoMatch := &tls.ClientHelloInfo{ServerName: "nomatch", Conn: conn}

	// When cache is empty
	if cert, err := cfg.GetCertificate(hello); err == nil {
		t.Errorf("GetCertificate should return error when cache is empty, got: %v", cert)
	}
	if cert, err := cfg.GetCertificate(helloNoSNI); err == nil {
		t.Errorf("GetCertificate should return error when cache is empty even if server name is blank, got: %v", cert)
	}

	// When cache has one certificate in it
	firstCert := Certificate{Names: []string{"example.com"}, Certificate: tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"example.com"}}}}
	c.cacheCertificate(firstCert)
	if cert, err := cfg.GetCertificate(hello); err != nil {
		t.Errorf("Got an error but shouldn't have, when cert exists in cache: %v", err)
	} else if cert.Leaf.DNSNames[0] != "example.com" {
		t.Errorf("Got wrong certificate with exact match; expected 'example.com', got: %v", cert)
	}
	if _, err := cfg.GetCertificate(helloNoSNI); err == nil {
		t.Errorf("Did not get an error with no SNI and no DefaultServerName, but should have: %v", err)
	}

	// When retrieving wildcard certificate
	wildcardCert := Certificate{
		Names:       []string{"*.example.com"},
		Certificate: tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"*.example.com"}}},
		hash:        "(don't overwrite the first one)",
	}
	c.cacheCertificate(wildcardCert)
	if cert, err := cfg.GetCertificate(helloSub); err != nil {
		t.Errorf("Didn't get wildcard cert, got: cert=%v, err=%v ", cert, err)
	} else if cert.Leaf.DNSNames[0] != "*.example.com" {
		t.Errorf("Got wrong certificate, expected wildcard: %v", cert)
	}

	for _, h := range []*tls.ClientHelloInfo{helloNoSNI, helloNoMatch} {
		if _, err := cfg.GetCertificate(h); !errors.Is(err, ErrCertNotAvailable) {
			t.Errorf("SNI %q: expected ErrCertNotAvailable, got %v", h.ServerName, err)
		}
	}

	// When default SNI is set and SNI is missing, retrieve default cert
	cfg.DefaultServerName = "example.com"
	if cert, err := cfg.GetCertificate(helloNoSNI); err != nil {
		t.Errorf("Got an error with no SNI with DefaultServerName, but shouldn't have: %v", err)
	} else if cert == nil || cert.Leaf.DNSNames[0] != "example.com" {
		t.Errorf("Expected default cert, got: %v", cert)
	}

	// When default SNI is set and SNI is missing but IP address matches, retrieve IP cert
	ipCert := Certificate{
		Names:       []string{"127.0.0.1"},
		Certificate: tls.Certificate{Leaf: &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}},
		hash:        "(don't overwrite the first or second one)",
	}
	c.cacheCertificate(ipCert)
	if cert, err := cfg.GetCertificate(helloNoSNI); err != nil {
		t.Errorf("Got an error with no SNI but matching IP, but shouldn't have: %v", err)
	} else if cert == nil || len(cert.Leaf.IPAddresses) == 0 {
		t.Errorf("Expected IP cert, got: %v", cert)
	}
}

func TestGetCertDuringHandshakeWildcard(t *testing.T) {
	const wildcardName, serverName = "*.example.com", "test.example.com"
	for _, tc := range []struct {
		name                             string
		cached, valid, storedExact, deny bool
		wantName                         string
		wantIssued                       int32
	}{
		{name: "expired in cache", cached: true, wantName: serverName, wantIssued: 1},
		{name: "expired in storage", wantName: serverName, wantIssued: 1},
		{name: "exact in storage", cached: true, storedExact: true, wantName: serverName},
		{name: "valid in cache", cached: true, valid: true, wantName: wildcardName},
		{name: "valid in storage", valid: true, wantName: wildcardName},
		{name: "issuance denied", cached: true, deny: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			certCache := &Cache{
				cache:      make(map[string]Certificate),
				cacheIndex: make(map[string][]string),
				logger:     defaultTestLogger,
			}

			issuer := &handshakeTestIssuer{t: t}
			cfg := newWithCache(certCache, Config{
				Issuers:  []Issuer{issuer},
				Storage:  &FileStorage{Path: t.TempDir()},
				Logger:   defaultTestLogger,
				OnDemand: &OnDemandConfig{},
				OCSP:     OCSPConfig{DisableStapling: true},
			})
			certCache.options = CacheOptions{
				GetConfigForCert:   func(Certificate) (*Config, error) { return cfg, nil },
				RenewCheckInterval: DefaultRenewCheckInterval,
				OCSPCheckInterval:  DefaultOCSPCheckInterval,
				Logger:             defaultTestLogger,
			}

			now := time.Now()
			save := func(name string, valid bool) {
				t.Helper()
				key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				keyPEM, err := PEMEncodePrivateKey(key)
				if err != nil {
					t.Fatal(err)
				}
				expiry := now.Add(-2 * time.Hour)
				if valid {
					expiry = now.Add(24 * time.Hour)
				}
				if err := cfg.saveCertResource(ctx, issuer, CertificateResource{
					SANs:           []string{name},
					CertificatePEM: mustIssueCertificateForPublicKey(t, key.Public(), []string{name}, now.Add(-4*time.Hour), expiry),
					PrivateKeyPEM:  keyPEM,
				}); err != nil {
					t.Fatal(err)
				}
			}
			save(wildcardName, tc.valid)
			if tc.cached {
				if _, err := cfg.CacheManagedCertificate(ctx, wildcardName); err != nil {
					t.Fatal(err)
				}
			}
			if tc.storedExact {
				save(serverName, true)
			}

			denied := errors.New("issuance denied")
			if tc.deny {
				cfg.OnDemand.DecisionFunc = func(context.Context, string) error { return denied }
			}
			hello := &tls.ClientHelloInfo{ServerName: serverName}
			cert, err := cfg.getCertDuringHandshake(ctx, hello, true)
			if tc.deny {
				if !errors.Is(err, denied) || issuer.issued.Load() != 0 {
					t.Fatalf("expected denial without issuance, got err=%v, issued=%d", err, issuer.issued.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(cert.Names) != 1 || cert.Names[0] != tc.wantName || cert.Expired() {
				t.Fatalf("got %v, expired=%v; want valid %s", cert.Names, cert.Expired(), tc.wantName)
			}
			if got := issuer.issued.Load(); got != tc.wantIssued {
				t.Fatalf("issued %d times, want %d", got, tc.wantIssued)
			}
		})
	}
}

// TestGetCertDuringHandshakeWaiterErrorPropagation verifies that when the
// "leader" goroutine loading/obtaining a certificate for a name fails (e.g.
// an on-demand permission denial), the failure is propagated directly to all
// goroutines waiting on it. Without propagation, each waiter recursively
// re-enters the wait queue and eventually performs its own load/obtain
// attempt; under sustained handshake load for uncertificated names those
// recursing goroutines accumulate without bound, each pinning live TLS
// handshake state.
func TestGetCertDuringHandshakeWaiterErrorPropagation(t *testing.T) {
	const serverName = "denied.example.com"

	c := &Cache{
		cache:      make(map[string]Certificate),
		cacheIndex: make(map[string][]string),
		logger:     defaultTestLogger,
	}

	denyErr := errors.New("on-demand permission denied")
	release := make(chan struct{})
	var decisionCalls atomic.Int32
	cfg := &Config{
		Logger:    defaultTestLogger,
		certCache: c,
		OnDemand: &OnDemandConfig{
			DecisionFunc: func(ctx context.Context, name string) error {
				decisionCalls.Add(1)
				<-release // hold the leader so waiters queue behind it
				return denyErr
			},
		},
	}

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatalf("failed to create test connection: %v", err)
	}
	defer conn.Close()

	hello := &tls.ClientHelloInfo{ServerName: serverName, Conn: conn}
	ctx := context.Background()

	const numHandshakes = 5
	results := make(chan error, numHandshakes)

	// leader: takes the load slot for serverName and blocks in DecisionFunc
	go func() {
		_, err := cfg.getCertDuringHandshake(ctx, hello, true)
		results <- err
	}()

	// wait until the leader has registered itself in the wait queue
	for {
		certLoadWaitChansMu.Lock()
		_, registered := certLoadWaitChans[serverName]
		certLoadWaitChansMu.Unlock()
		if registered {
			break
		}
		time.Sleep(time.Millisecond)
	}

	// waiters: queue behind the leader
	for i := 1; i < numHandshakes; i++ {
		go func() {
			_, err := cfg.getCertDuringHandshake(ctx, hello, true)
			results <- err
		}()
	}

	// Wait until every handshake goroutine is PARKED — the waiters blocked
	// in the wait-queue select and the leader blocked on the release
	// channel in DecisionFunc — before releasing the leader. Merely being
	// inside getCertDuringHandshake isn't enough: a goroutine still in the
	// preamble would miss the wait queue once the leader's cleanup runs
	// and become a second leader.
	parked := func() (selecting, receiving int) {
		buf := make([]byte, 1<<20)
		stacks := string(buf[:runtime.Stack(buf, true)])
		for _, g := range strings.Split(stacks, "\n\n") {
			if !strings.Contains(g, ").getCertDuringHandshake(") {
				continue
			}
			if strings.Contains(g, "[select]") {
				selecting++
			} else if strings.Contains(g, "[chan receive]") {
				receiving++
			}
		}
		return
	}
	for {
		selecting, receiving := parked()
		if selecting >= numHandshakes-1 && receiving >= 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(release) // leader now fails with denyErr

	for i := 0; i < numHandshakes; i++ {
		if err := <-results; err == nil || !strings.Contains(err.Error(), denyErr.Error()) {
			t.Errorf("expected deny error, got: %v", err)
		}
	}

	// The decision func must have been called exactly once: only the leader
	// reaches the permission check; waiters receive its propagated error
	// rather than recursing into their own load/obtain attempts.
	if got := decisionCalls.Load(); got != 1 {
		t.Errorf("expected exactly 1 decision-func call (leader only), got %d", got)
	}
}

type handshakeTestIssuer struct {
	t      *testing.T
	issued atomic.Int32
}

func (i *handshakeTestIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	i.t.Helper()
	i.issued.Add(1)

	now := time.Now()
	certPEM := mustIssueCertificateForPublicKey(i.t, csr.PublicKey, csr.DNSNames, now.Add(-time.Hour), now.Add(time.Hour))
	return &IssuedCertificate{Certificate: certPEM}, nil
}

func (i *handshakeTestIssuer) IssuerKey() string { return "handshake_test" }

func mustIssueCertificateForPublicKey(t *testing.T, publicKey any, dnsNames []string, notBefore, notAfter time.Time) []byte {
	t.Helper()

	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating issuer key: %v", err)
	}

	commonName := ""
	if len(dnsNames) > 0 {
		commonName = dnsNames[0]
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, publicKey, signer)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestHandshakeCertificateErrors(t *testing.T) {
	hello := &tls.ClientHelloInfo{ServerName: "missing.example.com"}
	if _, err := DefaultCertificateSelector(hello, nil); !errors.Is(err, ErrCertNotAvailable) {
		t.Errorf("empty selection: got %v, want ErrCertNotAvailable", err)
	}

	unavailable := errors.New("permission service unavailable")
	for _, tc := range []struct {
		name, subject     string
		decisionErr, want error
	}{
		{"allowlist denial", "missing.example.com", nil, ErrCertDenied},
		{"explicit denial", "denied.example.com", fmt.Errorf("policy: %w", ErrCertDenied), ErrCertDenied},
		{"permission service failure", "error.example.com", unavailable, unavailable},
		{"invalid IDNA", "bad name.example.com", nil, ErrInvalidSubject},
		{"invalid subject", "example.com.", nil, ErrInvalidSubject},
	} {
		t.Run(tc.name, func(t *testing.T) {
			od := &OnDemandConfig{hostAllowlist: map[string]struct{}{"allowed.example.com": {}}}
			if tc.decisionErr != nil {
				od.DecisionFunc = func(context.Context, string) error { return tc.decisionErr }
			}
			cfg := &Config{Logger: defaultTestLogger, certCache: &Cache{}, OnDemand: od}
			_, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: tc.subject})
			for _, target := range []error{ErrCertNotAvailable, ErrCertDenied, ErrInvalidSubject, unavailable} {
				if errors.Is(err, target) != (target == tc.want) {
					t.Errorf("got %v, expected only %v to match, checking %v", err, tc.want, target)
				}
			}
		})
	}
}

func TestDefaultCertificateSelectorPrefersServerNameWhenNoneSupported(t *testing.T) {
	makeCert := func(name string, priv crypto.Signer) Certificate {
		t.Helper()
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(now.UnixNano()),
			Subject:               pkix.Name{CommonName: name},
			DNSNames:              []string{name},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
		if err != nil {
			t.Fatalf("creating certificate for %s: %v", name, err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parsing certificate for %s: %v", name, err)
		}
		return Certificate{
			Names:       []string{name},
			Certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf},
		}
	}

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generating P-384 key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}
	matching := makeCert("app.example.net", p384Key)
	other := makeCert("app.example.org", rsaKey)

	// TLS 1.2 client that supports neither candidate: ECDSA cipher suites
	// and P-256 only, so the P-384 cert fails the curve check and the RSA
	// cert fails the cipher suite check.
	hello := &tls.ClientHelloInfo{
		ServerName:        "app.example.net",
		SupportedVersions: []uint16{tls.VersionTLS12},
		CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
		SupportedCurves:   []tls.CurveID{tls.CurveP256},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
	}
	for _, choice := range []Certificate{matching, other} {
		if err := hello.SupportsCertificate(&choice.Certificate); err == nil {
			t.Fatalf("test setup: %s should not be client-supported", choice.Names[0])
		}
	}

	for _, choices := range [][]Certificate{{matching, other}, {other, matching}} {
		got, err := DefaultCertificateSelector(hello, choices)
		if err != nil {
			t.Fatalf("DefaultCertificateSelector: %v", err)
		}
		if len(got.Names) != 1 || got.Names[0] != "app.example.net" {
			t.Errorf("choices %v/%v: got %v, want the ServerName-matching cert", choices[0].Names, choices[1].Names, got.Names)
		}
	}
}

func TestHandshakeCertificateTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "timeout.example.com"
		hello := &tls.ClientHelloInfo{ServerName: name}
		cfg := &Config{Logger: defaultTestLogger, certCache: &Cache{}}
		ctx := t.Context()

		// Simulate in-flight operations that never finish.
		certLoadWaitChansMu.Lock()
		certLoadWaitChans[name] = &certLoadWaiter{done: make(chan struct{})}
		certLoadWaitChansMu.Unlock()
		obtainCertWaitChansMu.Lock()
		obtainCertWaitChans[name] = make(chan struct{})
		obtainCertWaitChansMu.Unlock()
		defer func() {
			certLoadWaitChansMu.Lock()
			delete(certLoadWaitChans, name)
			certLoadWaitChansMu.Unlock()
			obtainCertWaitChansMu.Lock()
			delete(obtainCertWaitChans, name)
			obtainCertWaitChansMu.Unlock()
		}()

		if _, err := cfg.getCertDuringHandshake(ctx, hello, true); !errors.Is(err, ErrCertTimeout) {
			t.Errorf("load: got %v, want ErrCertTimeout", err)
		}
		if _, err := cfg.obtainOnDemandCertificate(ctx, hello); !errors.Is(err, ErrCertTimeout) {
			t.Errorf("obtain: got %v, want ErrCertTimeout", err)
		}
		if _, err := cfg.renewDynamicCertificate(ctx, hello, Certificate{}); !errors.Is(err, ErrCertTimeout) {
			t.Errorf("renew: got %v, want ErrCertTimeout", err)
		}
	})
}

// delayedLoadStorage delays Load calls, simulating the slow storage
// reads of a process that is still starting up.
type delayedLoadStorage struct {
	Storage
	delay atomic.Int64 // nanoseconds
}

func (s *delayedLoadStorage) Load(ctx context.Context, key string) ([]byte, error) {
	if d := time.Duration(s.delay.Load()); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.Storage.Load(ctx, key)
}

// failingLoadStorage delays Load calls by delay, then fails them with
// err, simulating a storage backend whose reads fail at startup.
type failingLoadStorage struct {
	Storage
	delay time.Duration
	err   error
}

func (s *failingLoadStorage) Load(ctx context.Context, key string) ([]byte, error) {
	if s.delay > 0 {
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, s.err
}

// managedLoadTestConfig returns a Config backed by storage, set up the
// same way as in production at process startup: an ACME issuer, OCSP
// stapling and ARI disabled, and an empty certificate cache.
func managedLoadTestConfig(storage Storage) (*Config, *ACMEIssuer) {
	am := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	cfg := &Config{
		Issuers:    []Issuer{am},
		Storage:    storage,
		Logger:     defaultTestLogger,
		DisableARI: true,
		certCache: &Cache{
			cache:      make(map[string]Certificate),
			cacheIndex: make(map[string][]string),
			logger:     defaultTestLogger,
		},
	}
	cfg.OCSP.DisableStapling = true
	return cfg, am
}

// TestGetCertificateWaitsForManagedLoad is a regression test for
// https://github.com/caddyserver/caddy/issues/8431: a certificate that
// is already in storage must be served to a handshake that arrives
// while ManageAsync is still loading it in the background, as happens
// at process startup; before the fix, such a handshake failed with
// "no certificate available".
func TestGetCertificateWaitsForManagedLoad(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name       string
		managed    string // name passed to ManageAsync
		serverName string // SNI sent by the client
	}{
		{name: "exact name", managed: "example.test", serverName: "example.test"},
		{name: "wildcard", managed: "*.example.test", serverName: "s1.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := &delayedLoadStorage{Storage: &FileStorage{Path: t.TempDir()}}
			cfg, am := managedLoadTestConfig(storage)

			// a previous run already issued and stored a valid cert
			res := testIssuedCertResource(t, am, tc.managed, time.Now().Add(-time.Hour))
			if err := cfg.saveCertResource(ctx, am, res); err != nil {
				t.Fatalf("storing cert resource: %v", err)
			}

			// storage reads become slow: the startup window
			const delay = 250 * time.Millisecond
			storage.delay.Store(int64(delay))

			// background certificate management begins, as at process startup
			if err := cfg.ManageAsync(ctx, []string{tc.managed}); err != nil {
				t.Fatalf("ManageAsync: %v", err)
			}

			// a handshake arrives immediately, while the initial load
			// is still in flight; it must wait for the load and then
			// be served the certificate
			hello := &tls.ClientHelloInfo{ServerName: tc.serverName, Conn: testConn{}}
			start := time.Now()
			cert, err := cfg.GetCertificate(hello)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("expected handshake during initial managed load to succeed, got: %v", err)
			}
			if cert == nil || cert.Leaf == nil {
				t.Fatalf("expected a certificate, got: %v", cert)
			}
			if elapsed < delay {
				t.Errorf("expected handshake to wait for the managed load (at least %v), but it returned after %v", delay, elapsed)
			}
		})
	}
}

// TestGetCertificateManagedLoadFailure verifies that a handshake whose
// name's managed load fails does not hang: once the load is over, the
// handshake falls through to the usual "no certificate available"
// error, promptly.
func TestGetCertificateManagedLoadFailure(t *testing.T) {
	ctx := context.Background()
	const domain = "example.test"

	storage := &failingLoadStorage{
		Storage: &FileStorage{Path: t.TempDir()},
		delay:   300 * time.Millisecond,
		err:     errors.New("simulated storage failure"),
	}
	cfg, _ := managedLoadTestConfig(storage)

	if err := cfg.ManageAsync(ctx, []string{domain}); err != nil {
		t.Fatalf("ManageAsync: %v", err)
	}

	hello := &tls.ClientHelloInfo{ServerName: domain, Conn: testConn{}}
	start := time.Now()
	_, err := cfg.GetCertificate(hello)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "no certificate available") {
		t.Fatalf("expected 'no certificate available' error after failed managed load, got: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Errorf("handshake took %v after a failed managed load; it must not hang", elapsed)
	}
}

// TestWaitForManagedLoad checks when handshakes that miss the cache wait for
// certificates being loaded by ManageAsync, and that they don't wait longer
// than necessary.
func TestWaitForManagedLoad(t *testing.T) {
	const name, wildcard = "s1.example.test", "*.example.test"
	never := time.Duration(-1)

	type load struct {
		name     string
		duration time.Duration
		fail     bool // finishes without caching a certificate
	}
	for _, tc := range []struct {
		desc        string
		cached      string // certificate in the cache from the start
		loads       []load
		serverName  string
		defaultName string
		onDemand    bool
		wait        time.Duration
		expect      string // empty if no certificate is expected
	}{
		{desc: "nothing loading", serverName: name},
		{desc: "unrelated load", serverName: name, loads: []load{{name: "other.test", duration: never}}},
		{desc: "exact before wildcard", serverName: name, wait: time.Second, expect: name,
			loads: []load{{name: name, duration: time.Second}, {name: wildcard, duration: never}}},
		{desc: "wildcard before exact", serverName: name, wait: time.Second, expect: wildcard,
			loads: []load{{name: name, duration: never}, {name: wildcard, duration: time.Second}}},
		{desc: "exact fails before wildcard loads", serverName: name, wait: 2 * time.Second, expect: wildcard,
			loads: []load{{name: name, duration: time.Second, fail: true}, {name: wildcard, duration: 2 * time.Second}}},
		{desc: "all fail", serverName: name, wait: 2 * time.Second,
			loads: []load{{name: name, duration: time.Second, fail: true}, {name: wildcard, duration: 2 * time.Second, fail: true}}},
		{desc: "stuck", serverName: name, wait: managedLoadWaitTimeout,
			loads: []load{{name: name, duration: never}}},
		{desc: "stuck with another load of same name", serverName: name, wait: time.Second, expect: name,
			loads: []load{{name: name, duration: never}, {name: name, duration: time.Second}}},
		{desc: "fails before another load of same name", serverName: name, wait: 2 * time.Second, expect: name,
			loads: []load{{name: name, duration: time.Second, fail: true}, {name: name, duration: 2 * time.Second}}},
		{desc: "no SNI with default loading", defaultName: name, wait: time.Second, expect: name,
			loads: []load{{name: name, duration: time.Second}}},
		{desc: "no SNI with default cached", cached: name, defaultName: name, expect: name,
			loads: []load{{name: name, duration: never}}},
		{desc: "on-demand doesn't wait", serverName: name, onDemand: true,
			loads: []load{{name: wildcard, duration: never}}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, issuer := managedLoadTestConfig(nil)
				cfg.DefaultServerName = tc.defaultName
				if tc.onDemand {
					cfg.OnDemand = &OnDemandConfig{DecisionFunc: func(context.Context, string) error { return ErrCertDenied }}
				}
				makeCert := func(name string) Certificate {
					res := testIssuedCertResource(t, issuer, name, time.Now().Add(-time.Hour))
					cert, err := makeCertificate(res.CertificatePEM, res.PrivateKeyPEM)
					if err != nil {
						t.Fatal(err)
					}
					return cert
				}
				if tc.cached != "" {
					cfg.certCache.cacheCertificate(makeCert(tc.cached))
				}
				for _, l := range tc.loads {
					end := cfg.certCache.beginManagedLoad(l.name)
					if l.duration == never {
						defer end()
						continue
					}
					cert := makeCert(l.name)
					time.AfterFunc(l.duration, func() {
						if !l.fail {
							cfg.certCache.cacheCertificate(cert)
						}
						end()
					})
				}

				start := time.Now()
				cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: tc.serverName, Conn: testConn{}})
				if elapsed := time.Since(start); elapsed != tc.wait {
					t.Errorf("expected to wait %v, but waited %v", tc.wait, elapsed)
				}
				if tc.expect == "" {
					if err == nil {
						t.Error("expected an error")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if actual := cert.Leaf.DNSNames[0]; actual != tc.expect {
					t.Errorf("expected certificate for %s, got %s", tc.expect, actual)
				}
			})
		})
	}
}

func TestWaitForManagedLoadCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, _ := managedLoadTestConfig(nil)
		end := cfg.certCache.beginManagedLoad("example.test")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		_, err := cfg.getCertDuringHandshake(ctx, &tls.ClientHelloInfo{ServerName: "example.test", Conn: testConn{}}, true)
		if err == nil {
			t.Error("expected an error")
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Errorf("expected to stop waiting when context is done, but waited %v", elapsed)
		}
		end()
		if len(cfg.certCache.managedLoads) != 0 {
			t.Error("finished load was not removed")
		}
	})
}

// blockingIssuer waits for release before issuing a certificate.
type blockingIssuer struct {
	handshakeTestIssuer
	release chan struct{}
}

func (i *blockingIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	<-i.release
	return i.handshakeTestIssuer.Issue(ctx, csr)
}

// A wildcard certificate can expire while one for the exact name is still being
// obtained in the background. The next handshake must wait only for the latter.
func TestGetCertDuringHandshakeWildcardExpiresDuringIssuance(t *testing.T) {
	const wildcardName, serverName = "*.example.com", "expiring.example.com"
	synctest.Test(t, func(t *testing.T) {
		// let FileStorage lock refreshers exit before leaving virtual time
		defer time.Sleep(2 * lockFreshnessInterval)
		issuer := &blockingIssuer{handshakeTestIssuer{t: t}, make(chan struct{})}
		cfg := newWithCache(&Cache{
			cache: make(map[string]Certificate), cacheIndex: make(map[string][]string), logger: defaultTestLogger,
		}, Config{
			Issuers: []Issuer{issuer}, Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger,
			OnDemand: &OnDemandConfig{}, OCSP: OCSPConfig{DisableStapling: true},
		})
		cfg.certCache.options.GetConfigForCert = func(Certificate) (*Config, error) { return cfg, nil }
		saveTestCertResource(t, cfg, issuer, wildcardName, time.Now().Add(-90*24*time.Hour+time.Minute))
		if _, err := cfg.CacheManagedCertificate(t.Context(), wildcardName); err != nil {
			t.Fatal(err)
		}
		hello := &tls.ClientHelloInfo{ServerName: serverName, Conn: testConn{}}
		if cert, err := cfg.getCertDuringHandshake(t.Context(), hello, true); err != nil || cert.Names[0] != wildcardName {
			t.Fatalf("before expiration: got %v (error: %v)", cert.Names, err)
		}
		time.Sleep(2 * time.Minute)

		time.AfterFunc(time.Second, func() { close(issuer.release) })
		start := time.Now()
		cert, err := cfg.getCertDuringHandshake(t.Context(), hello, true)
		if err != nil || cert.Names[0] != serverName {
			t.Errorf("after expiration: got %v (error: %v)", cert.Names, err)
		}
		if waited := time.Since(start); waited > 30*time.Second {
			t.Errorf("handshake waited %v for a certificate that took a second", waited)
		}
		synctest.Wait()
	})
}

// With a cache that is almost full, certificates are looked up in storage
// too. If there's none, the result must be the same as otherwise.
func TestGetCertificateNotInStorageWithFullCache(t *testing.T) {
	const name = "example.com"
	cfg, issuer, _, _ := testLocalCacheConfig(t)
	cfg.OCSP.DisableStapling = true
	cfg.certCache.options.Capacity = 1
	saveTestCertResource(t, cfg, issuer, name, time.Now())
	if _, err := cfg.CacheManagedCertificate(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	hello := &tls.ClientHelloInfo{ServerName: "missing.example.net", Conn: testConn{}}
	if _, err := cfg.GetCertificateWithContext(t.Context(), hello); !errors.Is(err, ErrCertNotAvailable) {
		t.Errorf("got error %v, want %v", err, ErrCertNotAvailable)
	}
	cfg.FallbackServerName = name
	if cert, err := cfg.GetCertificateWithContext(t.Context(), hello); err != nil || cert.Leaf == nil || cert.Leaf.VerifyHostname(name) != nil {
		t.Errorf("fallback certificate not used (error: %v)", err)
	}
}

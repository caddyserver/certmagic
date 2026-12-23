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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	mgr := newTestManager(t, Options{})

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	conn, _ := net.Dial("tcp", l.Addr().String())
	if conn == nil {
		t.Fatal("failed to create test connection")
	}
	defer conn.Close()

	hello := &tls.ClientHelloInfo{ServerName: "example.com", Conn: conn}
	helloSub := &tls.ClientHelloInfo{ServerName: "sub.example.com", Conn: conn}
	helloNoSNI := &tls.ClientHelloInfo{Conn: conn}
	helloNoMatch := &tls.ClientHelloInfo{ServerName: "nomatch", Conn: conn}

	if cert, err := mgr.GetCertificate(hello); err == nil {
		t.Errorf("GetCertificate should fail when cache is empty, got: %v", cert)
	}
	if cert, err := mgr.GetCertificate(helloNoSNI); err == nil {
		t.Errorf("GetCertificate should fail when cache is empty and SNI is blank, got: %v", cert)
	}

	firstCert := Certificate{Names: []string{"example.com"}, hash: "first", Certificate: tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"example.com"}}}}
	mgr.cacheCertificate(firstCert)
	if cert, err := mgr.GetCertificate(hello); err != nil {
		t.Errorf("unexpected error when cert exists in cache: %v", err)
	} else if cert.Leaf.DNSNames[0] != "example.com" {
		t.Errorf("got wrong cert: %v", cert)
	}
	if _, err := mgr.GetCertificate(helloNoSNI); err == nil {
		t.Error("expected error with no SNI and no DefaultServerName")
	}

	wildcardCert := Certificate{
		Names:       []string{"*.example.com"},
		Certificate: tls.Certificate{Leaf: &x509.Certificate{DNSNames: []string{"*.example.com"}}},
		hash:        "wildcard",
	}
	mgr.cacheCertificate(wildcardCert)
	if cert, err := mgr.GetCertificate(helloSub); err != nil {
		t.Errorf("didn't get wildcard cert: %v", err)
	} else if cert.Leaf.DNSNames[0] != "*.example.com" {
		t.Errorf("expected wildcard cert, got: %v", cert)
	}

	for _, h := range []*tls.ClientHelloInfo{helloNoSNI, helloNoMatch} {
		if _, err := mgr.GetCertificate(h); !errors.Is(err, ErrCertNotAvailable) {
			t.Errorf("SNI %q: expected ErrCertNotAvailable, got %v", h.ServerName, err)
		}
	}

	p := Policy{DefaultServerName: "example.com"}
	mgr.Reconfigure(ReconfigureOptions{Policy: &p})
	if cert, err := mgr.GetCertificate(helloNoSNI); err != nil {
		t.Errorf("unexpected error with DefaultServerName: %v", err)
	} else if cert == nil || cert.Leaf.DNSNames[0] != "example.com" {
		t.Errorf("expected default cert, got: %v", cert)
	}

	ipCert := Certificate{
		Names:       []string{"127.0.0.1"},
		Certificate: tls.Certificate{Leaf: &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}},
		hash:        "ip",
	}
	mgr.cacheCertificate(ipCert)
	if cert, err := mgr.GetCertificate(helloNoSNI); err != nil {
		t.Errorf("unexpected error with matching IP: %v", err)
	} else if cert == nil || len(cert.Leaf.IPAddresses) == 0 {
		t.Errorf("expected IP cert, got: %v", cert)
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
			ctx := t.Context()
			issuer := &handshakeTestIssuer{t: t}
			policy := Policy{
				Issuers:  []Issuer{issuer},
				OnDemand: &OnDemandPolicy{},
				OCSP:     OCSPConfig{DisableStapling: true},
			}
			mgr := newTestManager(t, Options{Policy: policy})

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
				if err := mgr.saveCertResource(ctx, &policy, issuer.IssuerKey(), CertificateResource{
					SANs:           []string{name},
					CertificatePEM: mustIssueCertificateForPublicKey(t, key.Public(), []string{name}, now.Add(-4*time.Hour), expiry),
					PrivateKeyPEM:  keyPEM,
				}); err != nil {
					t.Fatal(err)
				}
			}
			save(wildcardName, tc.valid)
			if tc.cached {
				if _, err := mgr.CacheManagedCertificate(ctx, wildcardName); err != nil {
					t.Fatal(err)
				}
			}
			if tc.storedExact {
				save(serverName, true)
			}

			denied := errors.New("issuance denied")
			if tc.deny {
				policy.OnDemand.DecisionFunc = func(context.Context, string) error { return denied }
				mgr.Reconfigure(ReconfigureOptions{Policy: &policy})
			}
			hello := &tls.ClientHelloInfo{ServerName: serverName}
			cert, err := mgr.getCertDuringHandshake(ctx, &policy, hello, true)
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

func TestGetCertDuringHandshakeWaiterErrorPropagation(t *testing.T) {
	const serverName = "denied.example.com"

	denyErr := errors.New("on-demand permission denied")
	release := make(chan struct{})
	var decisionCalls atomic.Int32
	policy := Policy{
		OnDemand: &OnDemandPolicy{
			DecisionFunc: func(ctx context.Context, name string) error {
				decisionCalls.Add(1)
				<-release
				return denyErr
			},
		},
	}
	mgr := newTestManager(t, Options{Policy: policy})

	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	hello := &tls.ClientHelloInfo{ServerName: serverName, Conn: conn}
	ctx := t.Context()

	const numHandshakes = 5
	results := make(chan error, numHandshakes)

	go func() {
		_, err := mgr.getCertDuringHandshake(ctx, &policy, hello, true)
		results <- err
	}()

	for {
		mgr.certLoadWaitersMu.Lock()
		_, registered := mgr.certLoadWaiters[serverName]
		mgr.certLoadWaitersMu.Unlock()
		if registered {
			break
		}
		time.Sleep(time.Millisecond)
	}

	for i := 1; i < numHandshakes; i++ {
		go func() {
			_, err := mgr.getCertDuringHandshake(ctx, &policy, hello, true)
			results <- err
		}()
	}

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
	close(release)

	for range numHandshakes {
		if err := <-results; err == nil || !strings.Contains(err.Error(), denyErr.Error()) {
			t.Errorf("expected deny error, got: %v", err)
		}
	}
	if got := decisionCalls.Load(); got != 1 {
		t.Errorf("expected 1 decision-func call, got %d", got)
	}
}

type handshakeTestIssuer struct {
	t      *testing.T
	issued atomic.Int32
}

func (i *handshakeTestIssuer) Issue(_ context.Context, req IssueRequest) (*IssuedCertificate, error) {
	i.t.Helper()
	i.issued.Add(1)
	now := time.Now()
	certPEM := mustIssueCertificateForPublicKey(i.t, req.CSR.PublicKey, req.CSR.DNSNames, now.Add(-time.Hour), now.Add(time.Hour))
	return &IssuedCertificate{Chain: CertificateChain{ChainPEM: certPEM}}, nil
}

func (i *handshakeTestIssuer) IssuerKey() string { return "handshake_test" }

func mustIssueCertificateForPublicKey(t *testing.T, publicKey any, dnsNames []string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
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
		t.Fatal(err)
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
			od := &OnDemandPolicy{hostAllowlist: map[string]struct{}{"allowed.example.com": {}}}
			if tc.decisionErr != nil {
				od.DecisionFunc = func(context.Context, string) error { return tc.decisionErr }
			}
			mgr := newTestManager(t, Options{Policy: Policy{OnDemand: od}})
			_, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: tc.subject})
			for _, target := range []error{ErrCertNotAvailable, ErrCertDenied, ErrInvalidSubject, unavailable} {
				if errors.Is(err, target) != (target == tc.want) {
					t.Errorf("got %v, expected only %v to match, checking %v", err, tc.want, target)
				}
			}
		})
	}
}

func TestHandshakeCertificateTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "timeout.example.com"
		hello := &tls.ClientHelloInfo{ServerName: name}
		p := &Policy{}
		mgr := newTestManager(t, Options{Policy: *p})
		ctx := t.Context()

		mgr.certLoadWaitersMu.Lock()
		mgr.certLoadWaiters[name] = &certLoadWaiter{done: make(chan struct{})}
		mgr.certLoadWaitersMu.Unlock()
		mgr.obtainWaitersMu.Lock()
		mgr.obtainWaiters[name] = make(chan struct{})
		mgr.obtainWaitersMu.Unlock()

		if _, err := mgr.getCertDuringHandshake(ctx, p, hello, true); !errors.Is(err, ErrCertTimeout) {
			t.Errorf("load: got %v, want ErrCertTimeout", err)
		}
		if _, err := mgr.obtainOnDemandCertificate(ctx, p, hello); !errors.Is(err, ErrCertTimeout) {
			t.Errorf("obtain: got %v, want ErrCertTimeout", err)
		}
		spec := mgr.specsForPolicy(ctx, p)[0]
		if _, err := mgr.renewDynamicCertificate(ctx, p, spec, hello, Certificate{}); !errors.Is(err, ErrCertTimeout) {
			t.Errorf("renew: got %v, want ErrCertTimeout", err)
		}
	})
}

type delayedLoadStorage struct {
	Storage
	delay atomic.Int64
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

func managedLoadTestManager(t *testing.T, storage Storage) (*Manager, *Policy, *ACMEIssuer) {
	t.Helper()
	am := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	policy := Policy{
		Issuers:    []Issuer{am},
		DisableARI: true,
		OCSP:       OCSPConfig{DisableStapling: true},
	}
	mgr := newTestManager(t, Options{
		Storage: storage,
		Policy:  policy,
	})
	return mgr, &policy, am
}

func TestGetCertificateWaitsForManagedLoad(t *testing.T) {
	ctx := t.Context()

	for _, tc := range []struct {
		name       string
		managed    string
		serverName string
	}{
		{name: "exact name", managed: "example.test", serverName: "example.test"},
		{name: "wildcard", managed: "*.example.test", serverName: "s1.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := &delayedLoadStorage{Storage: &FileStorage{Path: t.TempDir()}}
			mgr, p, am := managedLoadTestManager(t, storage)

			res := testIssuedCertResource(t, am, tc.managed, time.Now().Add(-time.Hour))
			if err := mgr.saveCertResource(ctx, p, am.IssuerKey(), res); err != nil {
				t.Fatal(err)
			}

			const delay = 250 * time.Millisecond
			storage.delay.Store(int64(delay))

			if err := mgr.Manage(ctx, []string{tc.managed}, WithAsync()); err != nil {
				t.Fatalf("Manage(WithAsync): %v", err)
			}

			hello := &tls.ClientHelloInfo{ServerName: tc.serverName, Conn: testConn{}}
			start := time.Now()
			cert, err := mgr.GetCertificate(hello)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("expected handshake during initial managed load to succeed, got: %v", err)
			}
			if cert == nil || cert.Leaf == nil {
				t.Fatalf("expected a certificate, got: %v", cert)
			}
			if elapsed < delay {
				t.Errorf("expected handshake to wait at least %v, returned after %v", delay, elapsed)
			}
		})
	}
}

func TestGetCertificateManagedLoadFailure(t *testing.T) {
	ctx := t.Context()
	const domain = "example.test"

	storage := &failingLoadStorage{
		Storage: &FileStorage{Path: t.TempDir()},
		delay:   300 * time.Millisecond,
		err:     errors.New("simulated storage failure"),
	}
	mgr, _, _ := managedLoadTestManager(t, storage)

	if err := mgr.Manage(ctx, []string{domain}, WithAsync()); err != nil {
		t.Fatal(err)
	}

	hello := &tls.ClientHelloInfo{ServerName: domain, Conn: testConn{}}
	start := time.Now()
	_, err := mgr.GetCertificate(hello)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "no certificate available") {
		t.Fatalf("expected 'no certificate available', got: %v", err)
	}
	if elapsed > 10*time.Second {
		t.Errorf("handshake took %v after failed load", elapsed)
	}
}

func TestWaitForManagedLoad(t *testing.T) {
	const name, wildcard = "s1.example.test", "*.example.test"
	never := time.Duration(-1)

	type load struct {
		name     string
		duration time.Duration
		fail     bool
	}
	for _, tc := range []struct {
		desc        string
		cached      string
		loads       []load
		serverName  string
		defaultName string
		onDemand    bool
		wait        time.Duration
		expect      string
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
				mgr, p, issuer := managedLoadTestManager(t, nil)
				p.DefaultServerName = tc.defaultName
				if tc.onDemand {
					p.OnDemand = &OnDemandPolicy{DecisionFunc: func(context.Context, string) error { return ErrCertDenied }}
				}
				mgr.Reconfigure(ReconfigureOptions{Policy: p})

				makeCert := func(name string) Certificate {
					res := testIssuedCertResource(t, issuer, name, time.Now().Add(-time.Hour))
					cert, err := makeCertificate(res.CertificatePEM, res.PrivateKeyPEM)
					if err != nil {
						t.Fatal(err)
					}
					return cert
				}
				if tc.cached != "" {
					mgr.cacheCertificate(makeCert(tc.cached))
				}
				for _, l := range tc.loads {
					end := mgr.beginManagedLoad(l.name)
					if l.duration == never {
						defer end()
						continue
					}
					cert := makeCert(l.name)
					time.AfterFunc(l.duration, func() {
						if !l.fail {
							mgr.cacheCertificate(cert)
						}
						end()
					})
				}

				start := time.Now()
				cert, err := mgr.GetCertificate(&tls.ClientHelloInfo{ServerName: tc.serverName, Conn: testConn{}})
				if elapsed := time.Since(start); elapsed != tc.wait {
					t.Errorf("waited %v, want %v", elapsed, tc.wait)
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
					t.Errorf("got cert for %s, want %s", actual, tc.expect)
				}
			})
		})
	}
}

func TestWaitForManagedLoadCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr, p, _ := managedLoadTestManager(t, nil)
		end := mgr.beginManagedLoad("example.test")
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		_, err := mgr.getCertDuringHandshake(ctx, p, &tls.ClientHelloInfo{ServerName: "example.test", Conn: testConn{}}, true)
		if err == nil {
			t.Error("expected an error")
		}
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Errorf("waited %v, want 1s", elapsed)
		}
		end()
		if len(mgr.managedLoads) != 0 {
			t.Error("finished load was not removed")
		}
	})
}

type blockingIssuer struct {
	handshakeTestIssuer
	release chan struct{}
}

func (i *blockingIssuer) Issue(ctx context.Context, req IssueRequest) (*IssuedCertificate, error) {
	<-i.release
	return i.handshakeTestIssuer.Issue(ctx, req)
}

func TestGetCertDuringHandshakeWildcardExpiresDuringIssuance(t *testing.T) {
	const wildcardName, serverName = "*.example.com", "expiring.example.com"
	synctest.Test(t, func(t *testing.T) {
		defer time.Sleep(2 * lockFreshnessInterval)
		issuer := &blockingIssuer{handshakeTestIssuer{t: t}, make(chan struct{})}
		policy := Policy{
			Issuers:  []Issuer{issuer},
			OnDemand: &OnDemandPolicy{},
			OCSP:     OCSPConfig{DisableStapling: true},
		}
		mgr := newTestManager(t, Options{Policy: policy})

		saveTestCertResource(t, mgr, &policy, issuer, wildcardName, time.Now().Add(-90*24*time.Hour+time.Minute))
		if _, err := mgr.CacheManagedCertificate(t.Context(), wildcardName); err != nil {
			t.Fatal(err)
		}
		hello := &tls.ClientHelloInfo{ServerName: serverName, Conn: testConn{}}
		if cert, err := mgr.getCertDuringHandshake(t.Context(), &policy, hello, true); err != nil || cert.Names[0] != wildcardName {
			t.Fatalf("before expiration: got %v (error: %v)", cert.Names, err)
		}
		time.Sleep(2 * time.Minute)

		time.AfterFunc(time.Second, func() { close(issuer.release) })
		start := time.Now()
		cert, err := mgr.getCertDuringHandshake(t.Context(), &policy, hello, true)
		if err != nil || cert.Names[0] != serverName {
			t.Errorf("after expiration: got %v (error: %v)", cert.Names, err)
		}
		if waited := time.Since(start); waited > 30*time.Second {
			t.Errorf("handshake waited %v for a 1s issuance", waited)
		}
		synctest.Wait()
	})
}

func TestGetCertificateNotInStorageWithFullCache(t *testing.T) {
	const name = "example.com"
	mgr, p, issuer, _, _ := testLocalCacheManager(t)
	capOne := 1
	mgr.Reconfigure(ReconfigureOptions{Capacity: &capOne})

	saveTestCertResource(t, mgr, p, issuer, name, time.Now())
	if _, err := mgr.CacheManagedCertificate(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	hello := &tls.ClientHelloInfo{ServerName: "missing.example.net", Conn: testConn{}}
	if _, err := mgr.GetCertificateWithContext(t.Context(), hello); !errors.Is(err, ErrCertNotAvailable) {
		t.Errorf("got error %v, want %v", err, ErrCertNotAvailable)
	}
	p.FallbackServerName = name
	mgr.Reconfigure(ReconfigureOptions{Policy: p})
	if cert, err := mgr.GetCertificateWithContext(t.Context(), hello); err != nil || cert.Leaf == nil || cert.Leaf.VerifyHostname(name) != nil {
		t.Errorf("fallback certificate not used (error: %v)", err)
	}
}

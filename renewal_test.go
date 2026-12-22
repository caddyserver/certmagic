// Copyright 2015 Matthew Holt
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package certmagic

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/certmagic/internal/renewaljournal"
)

type renewalIssuer struct {
	id          string
	ca          *x509.Certificate
	key         crypto.Signer
	calls       int
	fail        error
	beforeIssue func()
}

func (i *renewalIssuer) IssuerKey() string { return i.id }

func (i *renewalIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	i.calls++
	if i.beforeIssue != nil {
		i.beforeIssue()
	}
	if i.fail != nil {
		return nil, i.fail
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(int64(i.calls)),
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, i.ca, csr.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func newRenewalTest(t *testing.T, name string) (*Config, *renewalIssuer) {
	t.Helper()
	ca, key, _ := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Renewal test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	issuer := &renewalIssuer{id: "renewal-test", ca: ca, key: key}
	cache := &Cache{
		cache:      make(map[string]Certificate),
		cacheIndex: make(map[string][]string),
		logger:     defaultTestLogger,
	}
	cfg := newWithCache(cache, Config{
		Storage: &FileStorage{Path: t.TempDir()}, Issuers: []Issuer{issuer},
		Logger: defaultTestLogger, OCSP: OCSPConfig{DisableStapling: true},
	})
	if err := cfg.ObtainCertSync(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.CacheManagedCertificate(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	return cfg, issuer
}

// Observe the leaf on a fresh verified connection, independent of the
// certificate returned by the renewal call and the contents of storage.
func servedLeaf(t *testing.T, cfg *Config, ca *x509.Certificate, name string) *x509.Certificate {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := tls.Server(a, cfg.TLSConfig())
	client := tls.Client(b, &tls.Config{ServerName: name, RootCAs: roots})
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return client.ConnectionState().PeerCertificates[0]
}

func TestRenewManagedCertificate(t *testing.T) {
	const name = "site.example"
	for _, tc := range []struct {
		name                      string
		reuse, rotate, wantNewKey bool
	}{
		{"default", false, false, true},
		{"keep key", true, false, false},
		{"override reuse", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, issuer := newRenewalTest(t, name)
			cfg.ReusePrivateKeys = tc.reuse
			old := servedLeaf(t, cfg, issuer.ca, name)
			renewed, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{RotateKey: tc.rotate})
			if err != nil {
				t.Fatal(err)
			}
			got := servedLeaf(t, cfg, issuer.ca, name)
			if old.Equal(got) || !renewed.Leaf.Equal(got) {
				t.Fatal("handshake did not serve the replacement")
			}
			changed := !bytes.Equal(old.RawSubjectPublicKeyInfo, got.RawSubjectPublicKeyInfo)
			if changed != tc.wantNewKey || cfg.ReusePrivateKeys != tc.reuse {
				t.Fatalf("key changed=%v, reuse policy=%v", changed, cfg.ReusePrivateKeys)
			}
			stored, err := cfg.loadManagedCertificate(t.Context(), name, cfg.Storage)
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(stored.Leaf) {
				t.Fatal("served and stored certificates differ")
			}
		})
	}
}

type rejectRenewalStore struct{ Storage }

func (s rejectRenewalStore) Store(ctx context.Context, key string, b []byte) error {
	if key == StorageKeys.SiteCert("renewal-test", "site.example") {
		return errors.New("storage unavailable")
	}
	return s.Storage.Store(ctx, key, b)
}

func TestRenewManagedCertificateFailure(t *testing.T) {
	const name = "site.example"
	for _, failure := range []string{"issuer", "storage", "missing assets", "denied"} {
		t.Run(failure, func(t *testing.T) {
			cfg, issuer := newRenewalTest(t, name)
			old := servedLeaf(t, cfg, issuer.ca, name)
			switch failure {
			case "issuer":
				issuer.fail = errors.New("issuer unavailable")
			case "storage":
				cfg.Storage = rejectRenewalStore{cfg.Storage}
			case "missing assets":
				if err := cfg.Storage.Delete(t.Context(), StorageKeys.CertsSitePrefix(issuer.IssuerKey(), name)); err != nil {
					t.Fatal(err)
				}
			case "denied":
				cfg.OnDemand = &OnDemandConfig{DecisionFunc: func(context.Context, string) error { return errors.New("denied") }}
			}
			if _, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{RotateKey: true}); err == nil {
				t.Fatal("expected renewal error")
			}
			if (failure == "denied" || failure == "missing assets") && issuer.calls != 1 {
				t.Fatal("unexpected issuance attempt")
			}
			if !old.Equal(servedLeaf(t, cfg, issuer.ca, name)) {
				t.Fatal("lost working certificate after failed renewal")
			}
		})
	}
}

// Unlike maintenance, a manual renewal must not
// obtain a certificate that isn't in storage anymore.
func TestRenewManagedCertificateMissingInStorage(t *testing.T) {
	const name = "example.com"
	cfg, issuer := newRenewalTest(t, name)
	if err := cfg.Storage.Delete(t.Context(), StorageKeys.CertsSitePrefix(issuer.id, name)); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got error %v, want %v", err, fs.ErrNotExist)
	}
	if issuer.calls != 1 {
		t.Errorf("a new certificate was obtained")
	}
}

func TestRenewManagedCertificateExactName(t *testing.T) {
	cfg, issuer := newRenewalTest(t, "*.example.com")
	for _, name := range []string{"unknown.test", "sub.example.com"} {
		if _, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{}); err == nil {
			t.Fatalf("renewed %q", name)
		}
	}
	if issuer.calls != 1 {
		t.Fatal("unexpected issuance")
	}
	cert, err := cfg.RenewManagedCertificate(t.Context(), "*.example.com", RenewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !servedLeaf(t, cfg, issuer.ca, "sub.example.com").Equal(cert.Leaf) {
		t.Fatal("wildcard not replaced")
	}
}

func TestRenewManagedCertificateConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Advance virtual time after unlocking so FileStorage's refresh
		// goroutines can observe the removed lock files and exit.
		defer time.Sleep(2 * lockFreshnessInterval)
		const name = "site.example"
		cfg, issuer := newRenewalTest(t, name)
		started, release := make(chan struct{}), make(chan struct{})
		issuer.beforeIssue = func() { close(started); <-release }
		type result struct {
			cert Certificate
			err  error
		}
		results := make(chan result, 2)
		renew := func() {
			c, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{})
			results <- result{c, err}
		}
		go renew()
		<-started
		waitCtx, cancel := context.WithCancel(t.Context())
		waitErr := make(chan error, 1)
		go func() {
			_, err := cfg.RenewManagedCertificate(waitCtx, name, RenewOptions{})
			waitErr <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-waitErr; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled waiter: %v", err)
		}
		go renew()
		synctest.Wait()
		close(release)
		a, b := <-results, <-results
		if a.err != nil || b.err != nil || a.cert.hash != b.cert.hash || issuer.calls != 2 {
			t.Fatalf("renewal errors: %v, %v, total issues: %d", a.err, b.err, issuer.calls)
		}
	})
}

func TestRenewManagedCertificateUnmanaged(t *testing.T) {
	const name = "unmanaged.example"
	cfg, issuer := newRenewalTest(t, "other.example")
	res := testIssuedCertResource(t, issuer, name, time.Now())
	if _, err := cfg.CacheUnmanagedCertificatePEMBytes(t.Context(), res.CertificatePEM, res.PrivateKeyPEM, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{}); err == nil || issuer.calls != 1 {
		t.Fatalf("unmanaged renewal: %v, issuance attempts %d", err, issuer.calls)
	}
}

func TestRenewManagedCertificateIssuerFallback(t *testing.T) {
	const name = "site.example"
	cfg, first := newRenewalTest(t, name)
	old := servedLeaf(t, cfg, first.ca, name)
	first.fail = errors.New("issuer unavailable")
	fallback := &renewalIssuer{id: "fallback", ca: first.ca, key: first.key}
	fallback.beforeIssue = func() {
		if !servedLeaf(t, cfg, first.ca, name).Equal(old) {
			t.Fatal("original certificate changed during issuance")
		}
	}
	cfg.Issuers = append(cfg.Issuers, fallback)
	cfg.LoadFirstUsableCert = true
	fresh, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.issuerKey != fallback.id || fresh.Leaf.Equal(old) || !servedLeaf(t, cfg, first.ca, name).Equal(fresh.Leaf) {
		t.Fatal("expected the replacement from the fallback issuer to be served")
	}
}

type journalTestStore struct {
	Storage
	failRead, failWrite bool
	polls               atomic.Int64
	assets              int
}

func (s *journalTestStore) Load(ctx context.Context, key string) ([]byte, error) {
	if key == renewaljournal.Key {
		s.polls.Add(1)
	} else {
		s.assets++
		if s.failRead {
			return nil, errors.New("assets unavailable")
		}
	}
	return s.Storage.Load(ctx, key)
}

func (s *journalTestStore) Store(ctx context.Context, key string, b []byte) error {
	if key == renewaljournal.Key && s.failWrite {
		return errors.New("journal unavailable")
	}
	return s.Storage.Store(ctx, key, b)
}

func TestRenewManagedCertificateJournal(t *testing.T) {
	const name = "site.example"
	ctx := t.Context()
	cfg, first := newRenewalTest(t, name)
	fallback := &renewalIssuer{id: "second", ca: first.ca, key: first.key}
	cfg.Issuers = append(cfg.Issuers, fallback)
	cfg.LoadFirstUsableCert = true
	peer := *cfg
	store := &journalTestStore{Storage: cfg.Storage}
	peer.Storage = store
	peer.LocalCache = &FileStorage{Path: t.TempDir()}
	peer.certCache = &Cache{cache: make(map[string]Certificate), cacheIndex: make(map[string][]string), logger: defaultTestLogger}
	peer.certCache.SetOptions(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return &peer, nil }})
	old, err := peer.CacheManagedCertificate(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	first.fail = errors.New("issuer offline")
	var fresh Certificate
	for range 2 {
		fresh, err = cfg.RenewManagedCertificate(ctx, name, RenewOptions{RotateKey: true})
		if err != nil {
			t.Fatal(err)
		}
	}
	store.failRead = true
	if err := peer.certCache.RefreshRenewals(ctx); err == nil {
		t.Fatal("missing reload error")
	}
	if !servedLeaf(t, &peer, first.ca, name).Equal(old.Leaf) {
		t.Fatal("failed reload displaced old certificate")
	}
	store.failRead = false
	if err := peer.certCache.RefreshRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	if !servedLeaf(t, &peer, first.ca, name).Equal(fresh.Leaf) {
		t.Fatal("missed latest replacement from fallback issuer")
	}
	store.assets = 0
	if err := peer.certCache.RefreshRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	if store.assets != 0 || store.polls.Load() != 3 || fallback.calls != 2 {
		t.Fatalf("unexpected reads or issuance: %d assets, %d polls, %d issues", store.assets, store.polls.Load(), fallback.calls)
	}
	peer.certCache.mu.Lock()
	peer.certCache.removeCertificate(fresh)
	peer.certCache.mu.Unlock()
	if err := peer.certCache.RefreshRenewals(ctx); err != nil {
		t.Fatal(err)
	}
	if store.polls.Load() != 3 {
		t.Fatal("still polling unused storage")
	}
}

func TestRenewManagedCertificateJournalWriteFailure(t *testing.T) {
	ctx := t.Context()
	const name = "site.example"
	cfg, issuer := newRenewalTest(t, name)
	cfg.Storage = &journalTestStore{Storage: cfg.Storage, failWrite: true}
	next, err := cfg.RenewManagedCertificate(ctx, name, RenewOptions{})
	if err != nil || !servedLeaf(t, cfg, issuer.ca, name).Equal(next.Leaf) {
		t.Fatalf("journal failure affected local renewal: %v", err)
	}
}

func TestRenewManagedCertificateJournalTimer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer time.Sleep(2 * lockFreshnessInterval)
		const name = "timer.example"
		cfg, issuer := newRenewalTest(t, name)
		peer := *cfg
		peer.OnDemand = &OnDemandConfig{}
		peer.certCache = NewCache(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return &peer, nil }, Logger: defaultTestLogger})
		defer peer.certCache.Stop()
		if _, err := peer.CacheManagedCertificate(t.Context(), name); err != nil {
			t.Fatal(err)
		}
		first, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// A stale peer forces another renewal before seeing the first notice.
		latest, err := peer.RenewManagedCertificate(t.Context(), name, RenewOptions{})
		if err != nil {
			t.Fatal(err)
		}
		cfg.certCache.SetOptions(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return cfg, nil }})
		if err := cfg.certCache.RefreshRenewals(t.Context()); err != nil {
			t.Fatal(err)
		}
		if first.hash == latest.hash || !servedLeaf(t, cfg, issuer.ca, name).Equal(latest.Leaf) {
			t.Fatal("missed renewal by stale writer")
		}
		final, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(71 * time.Second)
		synctest.Wait()
		if !servedLeaf(t, &peer, issuer.ca, name).Equal(final.Leaf) {
			t.Fatal("on-demand peer did not refresh on timer")
		}
	})
}

func TestRenewManagedCertificateJournalInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer time.Sleep(2 * lockFreshnessInterval)
		const name = "poll.example"
		cfg, _ := newRenewalTest(t, name)
		store := &journalTestStore{Storage: cfg.Storage}
		cfg.Storage = store
		cfg.OnDemand = &OnDemandConfig{}
		opts := CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return cfg, nil }, Logger: defaultTestLogger, RenewalJournalPollInterval: 15 * time.Minute}
		cfg.certCache = NewCache(opts)
		defer cfg.certCache.Stop()
		if _, err := cfg.CacheManagedCertificate(t.Context(), name); err != nil {
			t.Fatal(err)
		}
		check := func(after time.Duration, want int64) {
			t.Helper()
			synctest.Wait()
			time.Sleep(after)
			synctest.Wait()
			if store.polls.Load() != want {
				t.Fatalf("after %v got %d journal reads, want %d", after, store.polls.Load(), want)
			}
		}
		check(14*time.Minute, 0)
		check(time.Minute, 1)
		opts.RenewalJournalPollInterval = -1
		cfg.certCache.SetOptions(opts)
		check(time.Hour, 1)
		if err := cfg.certCache.RefreshRenewals(t.Context()); err != nil {
			t.Fatal(err)
		}
		check(time.Hour, 2)
		opts.RenewalJournalPollInterval = time.Minute
		cfg.certCache.SetOptions(opts)
		check(2*time.Minute, 4)
	})
}

// newRenewalPeer returns a config with its own cache that shares cfg's storage.
func newRenewalPeer(t *testing.T, cfg *Config, name string) *Config {
	t.Helper()
	peer := *cfg
	peer.certCache = &Cache{cache: make(map[string]Certificate), cacheIndex: make(map[string][]string), logger: defaultTestLogger}
	peer.certCache.SetOptions(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return &peer, nil }})
	if _, err := peer.CacheManagedCertificate(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	return &peer
}

// Cached certificates outlive the config that loaded them, whose
// storage may be closed, so notices must be read using the current one.
func TestRenewManagedCertificateJournalAfterReload(t *testing.T) {
	const name = "site.example"
	cfg, issuer := newRenewalTest(t, name)
	closed := &journalTestStore{Storage: cfg.Storage}
	peer := newRenewalPeer(t, &Config{
		Storage: closed, Issuers: cfg.Issuers, Logger: cfg.Logger, OCSP: cfg.OCSP,
		KeySource: cfg.KeySource, CertSelection: cfg.CertSelection,
	}, name)
	reloaded := *peer
	reloaded.Storage = cfg.Storage
	peer.certCache.SetOptions(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return &reloaded, nil }})

	fresh, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.certCache.RefreshRenewals(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := closed.polls.Load(); n != 0 {
		t.Errorf("read journal %d times from storage of the old config", n)
	}
	if !servedLeaf(t, &reloaded, issuer.ca, name).Equal(fresh.Leaf) {
		t.Error("missed forced renewal after config reload")
	}
}

// A peer may have renewed the certificate normally, which isn't
// in the journal, before this instance noticed.
func TestRenewManagedCertificateJournalNewerPeer(t *testing.T) {
	const name = "site.example"
	cfg, issuer := newRenewalTest(t, name)
	if err := cfg.RenewCertSync(t.Context(), name, true); err != nil {
		t.Fatal(err)
	}
	peer := newRenewalPeer(t, cfg, name)
	fresh, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.certCache.RefreshRenewals(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !servedLeaf(t, peer, issuer.ca, name).Equal(fresh.Leaf) {
		t.Error("peer with newer certificate missed forced renewal")
	}
}

// Maintenance may replace the cached certificate with one that
// was just renewed while a forced renewal is already in progress.
func TestRenewManagedCertificateDuringMaintenance(t *testing.T) {
	const name = "site.example"
	cfg, issuer := newRenewalTest(t, name)
	old := cfg.certCache.AllMatchingCertificates(name)[0]
	if err := cfg.RenewCertSync(t.Context(), name, true); err != nil {
		t.Fatal(err)
	}
	issuer.beforeIssue = func() {
		if _, err := cfg.reloadManagedCertificate(t.Context(), old); err != nil {
			t.Error(err)
		}
	}
	fresh, err := cfg.RenewManagedCertificate(t.Context(), name, RenewOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(cfg.certCache.AllMatchingCertificates(name)); n != 1 {
		t.Errorf("expected one cached certificate, got %d", n)
	}
	if !servedLeaf(t, cfg, issuer.ca, name).Equal(fresh.Leaf) {
		t.Error("forced renewal is not served")
	}
}

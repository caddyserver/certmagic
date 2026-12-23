package certmagic

import (
	"context"
	"crypto"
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
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// failingIssuer is a fake Issuer that always fails, simulating a CA
// challenge validation failure (e.g. because DNS is broken, as in
// caddyserver/caddy#7843). It counts how many times Issue was called so
// tests can assert on attempt cadence.
type failingIssuer struct {
	calls atomic.Int32
	err   error
}

func (fi *failingIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	fi.calls.Add(1)
	return nil, fi.err
}

func (fi *failingIssuer) IssuerKey() string { return "failing_test_issuer" }

// TestQueueRenewalTaskPacesRetriesItself is a regression test for
// caddyserver/caddy#7843: after a transient failure (e.g. a DNS outage)
// prevented renewal, the certificate did not get renewed again even after
// the underlying problem cleared, until the process was restarted.
//
// Root cause: queueRenewalTask used to submit a job to the package-level
// jm that internally looped through doWithRetry's retryIntervals schedule
// for up to maxRetryDuration (30 days) without returning. Because jm.Submit
// silently drops duplicate submissions for a name that is already
// in-flight, every subsequent periodic maintenance tick's call to
// queueRenewalTask for the same certificate was a silent no-op: the only
// thing actually driving retries was the single long-lived job's own
// internal sleep, which could be up to 6 hours between attempts, and,
// depending on scheduling, could appear to simply stop making progress.
//
// This test simulates two consecutive maintenance ticks in quick
// succession for a certificate whose issuer always fails, and asserts:
//  1. The first tick makes exactly one renewal attempt.
//  2. A second tick immediately afterward makes NO additional attempt,
//     because we are intentionally backing off (this is desired -- we
//     don't want to hammer the CA every RenewCheckInterval).
//  3. Once the backoff interval has elapsed, a third tick DOES make
//     another attempt -- proving that renewal attempts are paced by an
//     externally observable, bounded schedule (retryIntervals[0], on the
//     order of a minute) rather than being silently stuck behind a
//     multi-hour-or-longer sleep inside a single dedup-protected job.
func TestQueueRenewalTaskPacesRetriesItself(t *testing.T) {
	const domain = "example.com"
	issuer := &failingIssuer{err: fmt.Errorf("simulated DNS-01 challenge failure")}

	certCache := &Cache{
		cache:      make(map[string]Certificate),
		cacheIndex: make(map[string][]string),
		logger:     defaultTestLogger,
	}
	cfg := &Config{
		Issuers:          []Issuer{issuer},
		Storage:          &FileStorage{Path: t.TempDir()},
		Logger:           defaultTestLogger,
		DisableARI:       true, // keep the renewal-needed check to plain expiration logic
		ReusePrivateKeys: true, // avoid needing a KeySource for a fresh key
		certCache:        certCache,
	}
	cfg.OCSP.DisableStapling = true

	// Build an already-expired self-signed leaf certificate and stash it in
	// storage as the "current" cert resource, so loadCertResourceAnyIssuer
	// finds something to renew.
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-60 * 24 * time.Hour),
		NotAfter:     time.Now().Add(-1 * time.Hour), // already expired
	}
	leaf, priv, certPEM := mustIssueTestCertificate(t, tmpl, nil, nil)

	privPEM, err := PEMEncodePrivateKey(priv)
	if err != nil {
		t.Fatalf("encoding private key: %v", err)
	}

	certRes := CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: certPEM,
		PrivateKeyPEM:  privPEM,
		issuerKey:      issuer.IssuerKey(),
	}
	ctx := context.Background()
	if err := cfg.saveCertResource(ctx, issuer, certRes); err != nil {
		t.Fatalf("seeding cert resource in storage: %v", err)
	}

	oldCert := Certificate{
		Names:     []string{domain},
		managed:   true,
		issuerKey: issuer.IssuerKey(),
	}
	oldCert.Leaf = leaf

	jobName := "renew_" + domain
	// Make sure we start from a clean slate in the shared package-level
	// schedule, in case another test left state behind.
	renewalRetrySchedule.clear(jobName)
	t.Cleanup(func() { renewalRetrySchedule.clear(jobName) })

	// --- Tick 1: should make exactly one attempt, then back off. ---
	if err := certCache.queueRenewalTask(ctx, oldCert, cfg); err != nil {
		t.Fatalf("queueRenewalTask (tick 1): %v", err)
	}
	if !waitUntil(time.Second, func() bool { return issuer.calls.Load() == 1 }) {
		t.Fatalf("expected exactly 1 issuance attempt after tick 1, got %d", issuer.calls.Load())
	}
	// Give the job's error-handling path (which calls
	// renewalRetrySchedule.recordFailure) a moment to run after Issue
	// returns, since it happens in the jobManager worker goroutine.
	if !waitUntil(time.Second, func() bool { return !renewalRetrySchedule.readyFor(jobName) }) {
		t.Fatal("expected renewal name to be backing off after a failed attempt")
	}

	// --- Tick 2: fires immediately after tick 1; must NOT attempt again,
	// because we are still within the first backoff interval. This is the
	// crux of the fix: previously it was jm's dedup (silent, unbounded)
	// doing this job; now it's an explicit, bounded backoff check. ---
	if err := certCache.queueRenewalTask(ctx, oldCert, cfg); err != nil {
		t.Fatalf("queueRenewalTask (tick 2): %v", err)
	}
	time.Sleep(50 * time.Millisecond) // give any (unwanted) job a chance to run
	if got := issuer.calls.Load(); got != 1 {
		t.Fatalf("expected still only 1 issuance attempt immediately after tick 2 (should be backing off), got %d", got)
	}

	// --- Simulate the backoff interval elapsing by directly rewinding the
	// recorded schedule (equivalent to waiting retryIntervals[0], which we
	// don't want this test to actually spend real time on). ---
	renewalRetrySchedule.mu.Lock()
	if st, ok := renewalRetrySchedule.state[jobName]; ok {
		st.nextAttempt = time.Now().Add(-time.Millisecond)
	} else {
		t.Fatal("expected backoff state to be recorded for job name")
	}
	renewalRetrySchedule.mu.Unlock()

	// --- Tick 3: backoff has elapsed, so this tick must retry. ---
	if err := certCache.queueRenewalTask(ctx, oldCert, cfg); err != nil {
		t.Fatalf("queueRenewalTask (tick 3): %v", err)
	}
	if !waitUntil(time.Second, func() bool { return issuer.calls.Load() == 2 }) {
		t.Fatalf("expected a second issuance attempt once the backoff interval elapsed, got %d", issuer.calls.Load())
	}
}

// TestMaintenanceReleasesReadLockOnPanic ensures a panicking config callback
// does not leave the cache read-locked (caddyserver/caddy#8231).
func TestMaintenanceReleasesReadLockOnPanic(t *testing.T) {
	const wantPanic = "GetConfigForCert panic"

	for _, tc := range []struct {
		name string
		scan func(*Cache)
	}{
		{"renew", func(c *Cache) { _ = c.RenewManagedCertificates(context.Background()) }},
		{"ocsp", func(c *Cache) { c.updateOCSPStaples(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewCache(CacheOptions{
				GetConfigForCert: func(Certificate) (*Config, error) { panic(wantPanic) },
			})
			defer c.Stop()
			c.cacheCertificate(Certificate{
				Names:   []string{"example.com"},
				hash:    "example",
				managed: true,
				Certificate: tls.Certificate{
					Leaf: &x509.Certificate{NotAfter: time.Now().Add(time.Hour)},
				},
			})

			func() {
				defer func() {
					if got := recover(); got != wantPanic {
						t.Fatalf("recovered %v, want %q", got, wantPanic)
					}
				}()
				tc.scan(c)
			}()

			if !c.mu.TryLock() {
				t.Fatal("cache lock was not released after the scan panicked")
			}
			c.mu.Unlock()
		})
	}
}

// emptyListingStorage runs hook when the nth listing of the watched key comes
// back empty, before returning that listing to the caller. It stands for
// another goroutine running between the cleaner's listing of a site folder and
// what the cleaner does next.
type emptyListingStorage struct {
	*FileStorage
	watch        string
	nth          int32
	seen         atomic.Int32
	hook         func()
	beforeDelete func()
}

func (s *emptyListingStorage) Delete(ctx context.Context, key string) error {
	if key == s.watch && s.beforeDelete != nil {
		s.beforeDelete()
	}
	return s.FileStorage.Delete(ctx, key)
}

func (s *emptyListingStorage) List(ctx context.Context, prefix string, recursive bool) ([]string, error) {
	keys, err := s.FileStorage.List(ctx, prefix, recursive)
	if prefix == s.watch && err == nil && len(keys) == 0 && s.seen.Add(1) == s.nth {
		s.hook()
	}
	return keys, err
}

// cleanRaceSetup returns what the tests of storage cleaning against a
// first-time save have in common: a storage in which the site folder of
// domain exists and is empty, as it is right after a save has created it,
// and a config and issuer to do that save with.
func cleanRaceSetup(t *testing.T, domain string) (*emptyListingStorage, *Config, Issuer, CleanStorageOptions) {
	t.Helper()

	issuer := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	siteKey := StorageKeys.CertsSitePrefix(issuer.IssuerKey(), domain)
	fileStorage := &FileStorage{Path: t.TempDir()}
	if err := os.MkdirAll(fileStorage.Filename(siteKey), 0o700); err != nil {
		t.Fatalf("Expected no error creating site folder, got: %v", err)
	}
	storage := &emptyListingStorage{FileStorage: fileStorage, watch: siteKey}
	cfg := &Config{
		Issuers: []Issuer{issuer},
		Storage: storage,
		Logger:  defaultTestLogger,
		certCache: &Cache{
			cache:      make(map[string]Certificate),
			cacheIndex: make(map[string][]string),
			logger:     defaultTestLogger,
		},
	}
	issuer.config = cfg

	return storage, cfg, issuer, CleanStorageOptions{Logger: defaultTestLogger, ExpiredCerts: true}
}

func TestCleanStorageDeletesEmptySiteFolder(t *testing.T) {
	ctx := context.Background()
	storage, _, _, opts := cleanRaceSetup(t, "example.com")

	if err := CleanStorage(ctx, storage, opts); err != nil {
		t.Fatalf("Expected no error cleaning storage, got: %v", err)
	}

	if storage.Exists(ctx, storage.watch) {
		t.Errorf("Expected the empty site folder %s to be deleted", storage.watch)
	}
}

// A site folder that a save fills after the cleaner listed it as empty must
// not be deleted on the strength of that listing (issue #426).
func TestCleanStorageKeepsSiteFolderFilledAfterItWasListedEmpty(t *testing.T) {
	ctx := context.Background()
	const domain = "example.com"
	storage, cfg, issuer, opts := cleanRaceSetup(t, domain)

	// the cleaner lists a site folder twice before it decides to delete it;
	// the save happens right after the second listing
	storage.nth = 2
	storage.hook = func() { saveTestCertResource(t, cfg, issuer, domain, time.Now()) }

	if err := CleanStorage(ctx, storage, opts); err != nil {
		t.Fatalf("Expected no error cleaning storage, got: %v", err)
	}

	if storage.seen.Load() < storage.nth {
		t.Fatalf("Expected the cleaner to list the site folder at least %d times, got %d", storage.nth, storage.seen.Load())
	}
	assertCertResourceStored(t, storage, issuer, domain)
}

// trySaveStorage reports contention instead of blocking a synchronous
// save attempted from inside the cleaner's Delete call.
type trySaveStorage struct {
	*FileStorage
}

var errFolderLocked = errors.New("folder locked")

func (s trySaveStorage) Lock(ctx context.Context, key string) error {
	locked, err := s.TryLock(ctx, key)
	if err != nil {
		return err
	}
	if !locked {
		return errFolderLocked
	}
	return nil
}

func TestSaveCertResourceWaitsForCleanerDeletingSiteFolder(t *testing.T) {
	ctx := context.Background()
	const domain = "example.com"
	storage, cfg, issuer, opts := cleanRaceSetup(t, domain)
	certRes := testIssuedCertResource(t, issuer, domain, time.Now())
	cfg.Storage = trySaveStorage{storage.FileStorage}

	var saveErr error
	storage.beforeDelete = func() {
		saveErr = cfg.saveCertResource(ctx, issuer, certRes)
	}
	if err := CleanStorage(ctx, storage, opts); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(saveErr, errFolderLocked) {
		t.Fatalf("save during deletion returned %v, want folder lock contention", saveErr)
	}
	if err := cfg.saveCertResource(ctx, issuer, certRes); err != nil {
		t.Fatalf("save after cleanup: %v", err)
	}
	assertCertResourceStored(t, storage, issuer, domain)
}

func assertCertResourceStored(t *testing.T, storage Storage, issuer Issuer, domain string) {
	t.Helper()
	for _, key := range []string{
		StorageKeys.SitePrivateKey(issuer.IssuerKey(), domain),
		StorageKeys.SiteCert(issuer.IssuerKey(), domain),
		StorageKeys.SiteMeta(issuer.IssuerKey(), domain),
	} {
		if !storage.Exists(context.Background(), key) {
			t.Errorf("Expected %s to be in storage after the save and the cleaning", key)
		}
	}
}

func TestRenewAt(t *testing.T) {
	now := time.Now()
	later := now.Add(24 * time.Hour)
	past := now.Add(-time.Hour)
	for _, tc := range []struct {
		name                       string
		at, ari                    time.Time
		disableARI, expiring, want bool
	}{
		{name: "zero"},
		{name: "future", at: later},
		{name: "earlier than ARI", at: past, ari: later, want: true},
		{name: "ARI earlier", at: later, ari: past, want: true},
		{name: "zero preserves ARI", ari: past, want: true},
		{name: "disabled ARI", at: past, ari: later, disableARI: true, want: true},
		{name: "expiration earlier", at: later, expiring: true, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := &x509.Certificate{NotBefore: now.Add(-30 * 24 * time.Hour), NotAfter: now.Add(60 * 24 * time.Hour)}
			if tc.expiring {
				leaf.NotAfter = now.Add(7 * 24 * time.Hour)
			}
			cfg := &Config{
				certCache:  &Cache{},
				Logger:     defaultTestLogger,
				DisableARI: tc.disableARI,
				RenewAt:    func([]*x509.Certificate) time.Time { return tc.at },
			}
			cert := Certificate{Certificate: tls.Certificate{Leaf: leaf}, ari: acme.RenewalInfo{SelectedTime: tc.ari}}
			if got := cert.NeedsRenewal(cfg); got != tc.want {
				t.Fatalf("NeedsRenewal = %v, want %v", got, tc.want)
			}
		})
	}
}

type policyIssuer struct {
	ca    *x509.Certificate
	key   crypto.Signer
	calls atomic.Int32
}

func (*policyIssuer) IssuerKey() string { return "policy-test" }

func (i *policyIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(int64(i.calls.Add(1))),
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, i.ca, csr.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func TestRenewAtKeyRotation(t *testing.T) {
	for _, mode := range []string{"maintenance", "on-demand"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Let FileStorage lock refreshers exit before leaving virtual time.
				defer time.Sleep(2 * lockFreshnessInterval)
				ctx := t.Context()
				name := mode + ".example"
				cfg, _, _, _ := testLocalCacheConfig(t)
				ca, key, _ := mustIssueTestCertificate(t, &x509.Certificate{
					SerialNumber:          big.NewInt(100),
					NotBefore:             time.Now().Add(-time.Hour),
					NotAfter:              time.Now().Add(365 * 24 * time.Hour),
					IsCA:                  true,
					BasicConstraintsValid: true,
					KeyUsage:              x509.KeyUsageCertSign,
				}, nil, nil)
				issuer := &policyIssuer{ca: ca, key: key}
				cfg.Issuers = []Issuer{issuer}
				cfg.KeySource = StandardKeyGenerator{KeyType: P384}
				cfg.OCSP.DisableStapling = true
				cfg.certCache.SetOptions(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return cfg, nil }})
				if mode == "on-demand" {
					cfg.OnDemand = &OnDemandConfig{}
				}
				at := time.Now().Add(48 * time.Hour)
				cfg.RenewAt = func(chain []*x509.Certificate) time.Time {
					if key, ok := chain[0].PublicKey.(*ecdsa.PublicKey); ok && key.Curve == elliptic.P256() {
						return at
					}
					return time.Time{}
				}
				res := testIssuedCertResource(t, issuer, name, time.Now().Add(-time.Hour))
				later := at.Add(30 * 24 * time.Hour)
				res.IssuerData = mustJSON(acme.Certificate{RenewalInfo: &acme.RenewalInfo{SelectedTime: later, RetryAfter: &later}})
				if err := cfg.saveCertResource(ctx, issuer, res); err != nil {
					t.Fatal(err)
				}
				if _, err := cfg.CacheManagedCertificate(ctx, name); err != nil {
					t.Fatal(err)
				}
				check := func() {
					t.Helper()
					before := issuer.calls.Load()
					if err := cfg.certCache.RenewManagedCertificates(ctx); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if mode == "on-demand" {
						if issuer.calls.Load() != before {
							t.Fatal("maintenance renewed an on-demand certificate")
						}
						if _, err := cfg.GetCertificateWithContext(ctx, &tls.ClientHelloInfo{ServerName: name}); err != nil {
							t.Fatal(err)
						}
						synctest.Wait()
					}
				}
				check()
				if issuer.calls.Load() != 0 {
					t.Fatal("renewed too early")
				}
				time.Sleep(time.Until(at))
				check()
				if issuer.calls.Load() != 1 {
					t.Fatalf("expected one renewal, got %d", issuer.calls.Load())
				}
				time.Sleep(time.Hour)
				check()
				certs := cfg.certCache.AllMatchingCertificates(name)
				if len(certs) != 1 || certs[0].Leaf.PublicKey.(*ecdsa.PublicKey).Curve != elliptic.P384() || issuer.calls.Load() != 1 {
					t.Fatal("expected a single rotation to P-384")
				}
			})
		})
	}
}

func TestRenewAtPeerAlreadyRenewed(t *testing.T) {
	const name = "peer.example"
	ctx := t.Context()
	cfg, _, _, _ := testLocalCacheConfig(t)
	issuer := new(policyIssuer)
	cfg.Issuers = []Issuer{issuer}
	cfg.OCSP.DisableStapling = true
	cfg.certCache.SetOptions(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return cfg, nil }})
	now := time.Now()
	if err := cfg.saveCertResource(ctx, issuer, testIssuedCertResource(t, issuer, name, now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	old, err := cfg.CacheManagedCertificate(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RenewAt = func(chain []*x509.Certificate) time.Time {
		if chain[0].Equal(old.Leaf) {
			return now
		}
		return time.Time{}
	}
	if err := cfg.saveCertResource(ctx, issuer, testIssuedCertResource(t, issuer, name, now)); err != nil {
		t.Fatal(err)
	}
	if err := cfg.certCache.RenewManagedCertificates(ctx); err != nil {
		t.Fatal(err)
	}
	certs := cfg.certCache.AllMatchingCertificates(name)
	if len(certs) != 1 || certs[0].Leaf.Equal(old.Leaf) || issuer.calls.Load() != 0 {
		t.Fatal("expected to reload the peer's replacement without issuing")
	}
}

// A replacement that still matches the application's criteria
// must not be renewed on every check.
func TestRenewAtReplacementStillMatches(t *testing.T) {
	now := time.Now()
	at := now.Add(-time.Hour)
	cfg := &Config{
		certCache: &Cache{},
		Logger:    defaultTestLogger,
		RenewAt:   func([]*x509.Certificate) time.Time { return at },
	}
	for _, tc := range []struct {
		notBefore time.Time
		want      bool
	}{
		{notBefore: at.Add(-time.Minute), want: true},
		{notBefore: at, want: false},
		{notBefore: now, want: false},
	} {
		leaf := &x509.Certificate{NotBefore: tc.notBefore, NotAfter: now.Add(60 * 24 * time.Hour)}
		cert := Certificate{Certificate: tls.Certificate{Leaf: leaf}}
		if got := cert.NeedsRenewal(cfg); got != tc.want {
			t.Errorf("NotBefore %v after scheduled time: NeedsRenewal = %v, want %v", tc.notBefore.Sub(at), got, tc.want)
		}
	}
}

// RenewAt receives the full parsed chain so policies can trigger early renewal
// when an intermediate CA uses a deprecated key (such as ECDSA P-256), even if
// the leaf itself uses P-384.
func TestRenewAtInspectsIntermediateChain(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)

	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyPEM, err := PEMEncodePrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}

	makeChain := func(t *testing.T, caKey *ecdsa.PrivateKey, cn string) []byte {
		t.Helper()
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			t.Fatal(err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			DNSNames:     []string{"chain.example"},
			NotBefore:    now.Add(-24 * time.Hour),
			NotAfter:     now.Add(60 * 24 * time.Hour),
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
		)
	}

	p256InterChainPEM := makeChain(t, p256Key, "P-256 Intermediate")
	p384InterChainPEM := makeChain(t, p384Key, "P-384 Intermediate")

	cfg := &Config{
		certCache:  &Cache{},
		Logger:     defaultTestLogger,
		DisableARI: true,
		RenewAt: func(chain []*x509.Certificate) time.Time {
			for _, c := range chain {
				if key, ok := c.PublicKey.(*ecdsa.PublicKey); ok && key.Curve == elliptic.P256() {
					return past
				}
			}
			return time.Time{}
		},
	}

	// Both cached Certificate.NeedsRenewal and storage-backed managedCertNeedsRenewal
	// must trigger renewal for the P-384 leaf signed by a P-256 intermediate,
	// and must not trigger for the P-384 leaf signed by a P-384 intermediate.
	p256Cert, err := makeCertificate(p256InterChainPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !p256Cert.NeedsRenewal(cfg) {
		t.Fatal("expected P-384 leaf with P-256 intermediate to need renewal")
	}
	if _, _, needs := cfg.managedCertNeedsRenewal(CertificateResource{CertificatePEM: p256InterChainPEM}, false); !needs {
		t.Fatal("expected managedCertNeedsRenewal=true for P-256 intermediate chain")
	}

	p384Cert, err := makeCertificate(p384InterChainPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if p384Cert.NeedsRenewal(cfg) {
		t.Fatal("expected P-384 leaf with P-384 intermediate not to need renewal")
	}
	if _, _, needs := cfg.managedCertNeedsRenewal(CertificateResource{CertificatePEM: p384InterChainPEM}, false); needs {
		t.Fatal("expected managedCertNeedsRenewal=false for P-384 intermediate chain")
	}
}

// ariTestIssuer returns the same renewal window again.
type ariTestIssuer struct{ fakeIssuer }

func (*ariTestIssuer) GetRenewalInfo(_ context.Context, cert Certificate) (acme.RenewalInfo, error) {
	ari, retryAfter := cert.ari, time.Now().Add(6*time.Hour)
	ari.RetryAfter = &retryAfter
	return ari, nil
}

// If another instance replaced a certificate that wasn't due for renewal yet, we
// must not apply the renewal window of the new one to the old one, but use the new one.
func TestUpdateARIOfReplacedCertificate(t *testing.T) {
	const name = "example.com"
	const day = 24 * time.Hour
	for _, tc := range []struct {
		desc         string
		storedAge    time.Duration
		wantReplaced bool
	}{
		{desc: "replaced", storedAge: time.Hour, wantReplaced: true},
		{desc: "replaced with one that is due for renewal", storedAge: 80 * day},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			issuer := &ariTestIssuer{fakeIssuer{key: "acme"}}
			cfg, _, _, _ := testLocalCacheConfig(t)
			cfg.Issuers = []Issuer{issuer}
			cfg.OCSP.DisableStapling = true
			cfg.RenewalWindowRatio = DefaultRenewalWindowRatio
			cfg.certCache.options.GetConfigForCert = func(Certificate) (*Config, error) { return cfg, nil }
			save := func(id string, age, retryAfter time.Duration) {
				t.Helper()
				issued := time.Now().Add(-age)
				res := testIssuedCertResource(t, issuer, name, issued)
				ari := acme.RenewalInfo{UniqueIdentifier: id, SelectedTime: issued.Add(60 * day)}
				ari.SuggestedWindow.Start, ari.SuggestedWindow.End = issued.Add(59*day), issued.Add(61*day)
				next := time.Now().Add(retryAfter)
				ari.RetryAfter = &next
				res.IssuerData = mustJSON(acme.Certificate{RenewalInfo: &ari})
				if err := cfg.saveCertResource(t.Context(), issuer, res); err != nil {
					t.Fatal(err)
				}
			}

			save("old", 50*day, -time.Minute)
			old, err := cfg.CacheManagedCertificate(t.Context(), name)
			if err != nil {
				t.Fatal(err)
			}
			save("new", tc.storedAge, 6*time.Hour)
			if err := cfg.certCache.RenewManagedCertificates(t.Context()); err != nil {
				t.Fatal(err)
			}

			certs := cfg.certCache.getAllMatchingCerts(name)
			if len(certs) != 1 {
				t.Fatalf("expected one certificate in the cache, got %d", len(certs))
			}
			wantID := "old"
			if tc.wantReplaced {
				wantID = "new"
			}
			if replaced := certs[0].hash != old.hash; replaced != tc.wantReplaced || certs[0].ari.UniqueIdentifier != wantID {
				t.Errorf("got replaced=%t with renewal info of the %s certificate", replaced, certs[0].ari.UniqueIdentifier)
			}
		})
	}
}

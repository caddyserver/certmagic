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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/certmagic/internal/testutil"
	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/crypto/ocsp"
)

func TestSaveCertResource(t *testing.T) {
	ctx := context.Background()

	am := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	testConfig := &Config{
		Issuers:   []Issuer{am},
		Storage:   &FileStorage{Path: "./_testdata_tmp"},
		Logger:    defaultTestLogger,
		certCache: new(Cache),
	}
	am.config = testConfig

	testStorageDir := testConfig.Storage.(*FileStorage).Path
	defer func() {
		err := os.RemoveAll(testStorageDir)
		if err != nil {
			t.Fatalf("Could not remove temporary storage directory (%s): %v", testStorageDir, err)
		}
	}()

	domain := "example.com"
	certContents := "certificate"
	keyContents := "private key"

	cert := CertificateResource{
		SANs:           []string{domain},
		PrivateKeyPEM:  []byte(keyContents),
		CertificatePEM: []byte(certContents),
		IssuerData: mustJSON(acme.Certificate{
			URL: "https://example.com/cert",
		}),
		issuerKey: am.IssuerKey(),
	}

	err := testConfig.saveCertResource(ctx, am, cert)
	if err != nil {
		t.Fatalf("Expected no error, got: %v", err)
	}

	siteData, err := testConfig.loadCertResource(ctx, am, domain, testConfig.groundTruthStorage())
	if err != nil {
		t.Fatalf("Expected no error reading site, got: %v", err)
	}
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte("\t"), []byte(""))
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte("\n"), []byte(""))
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte(" "), []byte(""))
	if !reflect.DeepEqual(cert, siteData) {
		t.Errorf("Expected '%+v' to match '%+v'\n%s\n%s", cert.IssuerData, siteData.IssuerData, string(cert.IssuerData), string(siteData.IssuerData))
	}
}

type mockStorageWithLease struct {
	*FileStorage
	renewCalled  bool
	renewError   error
	lastLockKey  string
	lastDuration time.Duration
}

func (m *mockStorageWithLease) RenewLockLease(ctx context.Context, lockKey string, leaseDuration time.Duration) error {
	m.renewCalled = true
	m.lastLockKey = lockKey
	m.lastDuration = leaseDuration
	return m.renewError
}

func TestRenewLockLeaseDuration(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp(os.TempDir(), "certmagic-test*")
	testutil.RequireNoError(t, err, "allocating tmp dir")
	defer os.RemoveAll(tmpDir)

	mockStorage := &mockStorageWithLease{
		FileStorage: &FileStorage{Path: tmpDir},
	}

	// Test attempt 0
	cfg := &Config{Logger: defaultTestLogger}
	cfg.renewLockLease(ctx, mockStorage, "test-lock", 0)
	expected := retryIntervals[0] + DefaultACME.CertObtainTimeout
	testutil.RequireEqual(t, expected, mockStorage.lastDuration)

	// Test attempt beyond array bounds
	cfg.renewLockLease(ctx, mockStorage, "test-lock", 999)
	expected = maxRetryDuration + DefaultACME.CertObtainTimeout
	testutil.RequireEqual(t, expected, mockStorage.lastDuration)
}

// Test that lease renewal works when storage supports it
func TestRenewLockLeaseWithInterface(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp(os.TempDir(), "certmagic-test*")
	testutil.RequireNoError(t, err, "allocating tmp dir")
	defer os.RemoveAll(tmpDir)

	mockStorage := &mockStorageWithLease{
		FileStorage: &FileStorage{Path: tmpDir},
	}

	cfg := &Config{Logger: defaultTestLogger}
	err = cfg.renewLockLease(ctx, mockStorage, "test-lock", 0)
	testutil.RequireNoError(t, err)

	testutil.RequireEqual(t, true, mockStorage.renewCalled)
}

// Test that no error occurs when storage doesn't support lease renewal
func TestRenewLockLeaseWithoutInterface(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp(os.TempDir(), "certmagic-test*")
	testutil.RequireNoError(t, err, "allocating tmp dir")
	defer os.RemoveAll(tmpDir)

	storage := &FileStorage{Path: tmpDir}

	cfg := &Config{Logger: defaultTestLogger}
	err = cfg.renewLockLease(ctx, storage, "test-lock", 0)
	testutil.RequireNoError(t, err)
}

func mustJSON(val any) []byte {
	result, err := json.Marshal(val)
	if err != nil {
		panic("marshaling JSON: " + err.Error())
	}
	return result
}

// fakeIssuer signs the requested key locally, without contacting a CA.
type fakeIssuer struct {
	key        string
	certPEM    []byte
	issueCalls int
	err        error
}

func (f *fakeIssuer) IssuerKey() string { return f.key }

func (f *fakeIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	f.issueCalls++
	if f.err != nil {
		return nil, f.err
	}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Test CA"}}
	leaf := &x509.Certificate{
		SerialNumber:   big.NewInt(1),
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(90 * 24 * time.Hour),
		DNSNames:       csr.DNSNames,
		IPAddresses:    csr.IPAddresses,
		EmailAddresses: csr.EmailAddresses,
		URIs:           csr.URIs,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, csr.PublicKey, signer)
	if err != nil {
		return nil, err
	}
	f.certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &IssuedCertificate{Certificate: f.certPEM}, nil
}

// TestRenewCertObtainsWhenIssuerChanged is a regression test for
// https://github.com/caddyserver/caddy/issues/6732. When the issuer is changed
// between config reloads, the previously-obtained certificate remains stored
// under the OLD issuer's storage path. Because renewal reuses the stored
// certificate resource, a naive renewal looks for the resource under the
// currently-configured (new) issuer only, never finds it, and retries in vain
// until the certificate expires. Renewal must instead fall back to obtaining a
// fresh certificate from the currently-configured issuer.
func TestRenewCertObtainsWhenIssuerChanged(t *testing.T) {
	ctx := context.Background()
	domain := "example.com"

	storageDir := "./_testdata_renew_issuer_change"
	storage := &FileStorage{Path: storageDir}
	defer os.RemoveAll(storageDir)

	oldIssuer := &fakeIssuer{key: "old-issuer"}
	newIssuer := &fakeIssuer{key: "new-issuer"}

	// Seed storage with the existing certificate resource under the OLD issuer's
	// key only -- exactly the on-disk state after the issuer is changed.
	seedCfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{oldIssuer},
		Storage: storage,
		Logger:  defaultTestLogger,
	})
	err := seedCfg.saveCertResource(ctx, oldIssuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: []byte("old issuer certificate"),
		PrivateKeyPEM:  []byte("old issuer private key"),
		IssuerData:     mustJSON(acme.Certificate{URL: "https://old.example/cert"}),
		issuerKey:      oldIssuer.IssuerKey(),
	})
	if err != nil {
		t.Fatalf("seeding old certificate resource: %v", err)
	}

	// Config is reloaded with a DIFFERENT issuer; the old certificate is still
	// managed/cached, so renewal is eventually triggered for it. Use the
	// synchronous (interactive) path so a failure surfaces immediately instead
	// of being retried until the max retry duration.
	cfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{newIssuer},
		Storage: storage,
		Logger:  defaultTestLogger,
	})

	// Precondition: the new issuer has no resources in storage yet, so a naive
	// renewal would fail to load the certificate resource.
	if cfg.storageHasCertResources(ctx, newIssuer, domain) {
		t.Fatalf("precondition failed: new issuer unexpectedly already has certificate resources in storage")
	}

	if err := cfg.RenewCertSync(ctx, domain, false); err != nil {
		t.Fatalf("RenewCertSync after issuer change should obtain a new certificate, got error: %v", err)
	}

	if newIssuer.issueCalls == 0 {
		t.Error("expected the new issuer to issue a certificate (obtain fallback), but Issue was never called")
	}
	if !cfg.storageHasCertResources(ctx, newIssuer, domain) {
		t.Errorf("expected certificate resources to be stored under the new issuer %q after renewal", newIssuer.IssuerKey())
	}
}

// renewalStorage deliberately exposes only the required Storage interface.
// Hooks allow a save or cleanup to finish at a specific point in the scan.
type renewalStorage struct {
	Storage
	beforeLock   func(string) error
	afterLoad    func(string) error
	beforeDelete func()
}

func (s renewalStorage) Lock(ctx context.Context, key string) error {
	if s.beforeLock != nil {
		if err := s.beforeLock(key); err != nil {
			return err
		}
	}
	return s.Storage.Lock(ctx, key)
}

func (s renewalStorage) Load(ctx context.Context, key string) ([]byte, error) {
	b, err := s.Storage.Load(ctx, key)
	if err == nil && s.afterLoad != nil {
		if err := s.afterLoad(key); err != nil {
			return nil, err
		}
	}
	return b, err
}

func (s renewalStorage) Delete(ctx context.Context, key string) error {
	if s.beforeDelete != nil {
		s.beforeDelete()
	}
	return s.Storage.Delete(ctx, key)
}

func TestRenewCertAfterCleanup(t *testing.T) {
	issuerErr := errors.New("issuer unavailable")
	for _, tc := range []struct {
		name    string
		renew   func(*Config, context.Context, string, bool) error
		wantErr error
	}{
		{"sync", (*Config).RenewCertSync, nil},
		{"async", (*Config).RenewCertAsync, nil},
		{"single attempt", (*Config).renewCertOnce, issuerErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			const domain = "kit.test"
			base := &FileStorage{Path: t.TempDir()}
			issuer := &fakeIssuer{key: "local", err: tc.wantErr}
			cfg := newWithCache(new(Cache), Config{Issuers: []Issuer{issuer}, Storage: base, Logger: defaultTestLogger})
			saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))

			// Cleanup wins just before renewal acquires the issuance lock.
			locks := 0
			cfg.Storage = renewalStorage{Storage: base, beforeLock: func(key string) error {
				if key == cfg.lockKey(certIssueLockOp, domain) {
					locks++
					return base.Delete(ctx, StorageKeys.CertsSitePrefix(issuer.key, domain))
				}
				return nil
			}}
			if err := tc.renew(cfg, ctx, domain, false); !errors.Is(err, tc.wantErr) {
				t.Fatalf("renew: got %v, want %v", err, tc.wantErr)
			}
			if locks != 1 || issuer.issueCalls != 1 {
				t.Fatalf("got %d issuance locks and %d attempts, want one each", locks, issuer.issueCalls)
			}
			if tc.wantErr == nil {
				assertCertResourceStored(t, base, issuer, domain)
				if got, err := base.Load(ctx, StorageKeys.SiteCert(issuer.key, domain)); err != nil || !bytes.Equal(got, issuer.certPEM) {
					t.Fatalf("stored certificate: %q, %v", got, err)
				}
			}
		})
	}
}

func TestRenewCertReturnsStorageError(t *testing.T) {
	const domain = "kit.test"
	base := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local"}
	cfg := newWithCache(new(Cache), Config{Issuers: []Issuer{issuer}, Storage: base, Logger: defaultTestLogger})
	saveTestCertResource(t, cfg, issuer, domain, time.Now())
	permErr := errors.New("permission denied")
	cfg.Storage = renewalStorage{Storage: base, afterLoad: func(key string) error {
		if key == StorageKeys.SiteCert(issuer.key, domain) {
			return permErr
		}
		return nil
	}}
	if err := cfg.RenewCertSync(t.Context(), domain, false); !errors.Is(err, permErr) || issuer.issueCalls != 0 {
		t.Fatalf("got %v and %d issuance attempts, want storage error and no issuance", err, issuer.issueCalls)
	}
}

func TestDeleteExpiredCertsLocksFolderDuringDeletion(t *testing.T) {
	const domain = "kit.test"
	base := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local"}
	cfg := &Config{Storage: base, Logger: defaultTestLogger}
	saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))
	fresh := testIssuedCertResource(t, issuer, domain, time.Now())
	cfg.Storage = trySaveStorage{base}
	var saveErr error
	storage := renewalStorage{Storage: base, beforeDelete: func() {
		saveErr = cfg.saveCertResource(t.Context(), issuer, fresh)
	}}
	if err := deleteExpiredCerts(t.Context(), storage, defaultTestLogger, 14*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(saveErr, errFolderLocked) {
		t.Fatalf("save during cleanup: got %v, want lock contention", saveErr)
	}
	if err := cfg.saveCertResource(t.Context(), issuer, fresh); err != nil {
		t.Fatal(err)
	}
	assertCertResourceStored(t, base, issuer, domain)
}

func TestDeleteExpiredCertsRechecksBeforeDelete(t *testing.T) {
	ctx := t.Context()
	const domain = "kit.test"
	base := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local"}
	cfg := &Config{Storage: base, Logger: defaultTestLogger}
	saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))
	fresh := testIssuedCertResource(t, issuer, domain, time.Now().Add(-time.Hour))
	certKey := StorageKeys.SiteCert(issuer.key, domain)
	replaced := false
	storage := renewalStorage{Storage: base, afterLoad: func(key string) error {
		if key == certKey && !replaced {
			replaced = true
			return cfg.saveCertResource(ctx, issuer, fresh)
		}
		return nil
	}}
	if err := deleteExpiredCerts(ctx, storage, defaultTestLogger, 14*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if !replaced {
		t.Fatal("cleaner never read the expired certificate")
	}
	assertCertResourceStored(t, base, issuer, domain)
	if got, err := base.Load(ctx, certKey); err != nil || !bytes.Equal(got, fresh.CertificatePEM) {
		t.Fatalf("renewed certificate lost: %v", err)
	}
}

// Reproduce the startup ordering in caddyserver/caddy#4776 and
// caddyserver/caddy#8533: management caches the old certificate, then
// cleanup removes its files before renewal acquires the issuance lock.
func TestManageOneAndCleanStorageRaceReplacesExpiredCertInCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	const domain = "kit.test"
	base := &FileStorage{Path: t.TempDir()}
	cleaned := make(chan error, 1)
	storage := renewalStorage{Storage: base, beforeLock: func(key string) error {
		if key != certIssueLockOp+"_"+domain {
			return nil
		}
		err := CleanStorage(ctx, base, CleanStorageOptions{
			Logger: defaultTestLogger, ExpiredCerts: true, ExpiredCertGracePeriod: 14 * 24 * time.Hour,
		})
		if err == nil && base.Exists(ctx, StorageKeys.CertsSitePrefix("local", domain)) {
			err = errors.New("cleanup did not remove the expired site")
		}
		select {
		case cleaned <- err:
		case <-ctx.Done():
			return ctx.Err()
		}
		return err
	}}

	issuer := &fakeIssuer{key: "local"}

	certCache := NewCache(CacheOptions{
		GetConfigForCert: func(Certificate) (*Config, error) { return nil, nil },
		Logger:           defaultTestLogger,
	})
	defer certCache.Stop()

	cfg := newWithCache(certCache, Config{
		Issuers: []Issuer{issuer},
		Storage: storage,
		Logger:  defaultTestLogger,
	})
	saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))

	if err := cfg.manageOne(ctx, domain, true); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-cleaned:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("renewal did not reach the issuance lock")
	}

	// The background job must replace the cached certificate as well.
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		certs := certCache.AllMatchingCertificates(domain)
		if len(certs) > 0 && !certs[0].Expired() {
			break
		}
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for certCache to replace expired cert for %s (cached=%d)", domain, len(certs))
		case <-ticker.C:
		}
	}

	if !cfg.storageHasCertResources(ctx, issuer, domain) {
		t.Fatalf("expected all 3 certificate assets to remain intact in storage")
	}
}

// lockHookStorage calls onLock after acquiring any lock.
type lockHookStorage struct {
	Storage
	onLock func()
}

func (s lockHookStorage) Lock(ctx context.Context, name string) error {
	err := s.Storage.Lock(ctx, name)
	s.onLock()
	return err
}

// If the process is killed while saving a renewed certificate, storage has the
// new key with the old certificate. A new certificate must be obtained then, but
// not if another instance was just saving them before we got the lock.
func TestMismatchedKeyInStorage(t *testing.T) {
	const name = "example.com"
	for _, onDemand := range []bool{false, true} {
		for _, saving := range []bool{false, true} {
			t.Run(fmt.Sprintf("on demand=%t/still saving=%t", onDemand, saving), func(t *testing.T) {
				ctx := t.Context()
				issuer := &fakeIssuer{key: "local"}
				cfg, _, _, _ := testLocalCacheConfig(t)
				cfg.Issuers = []Issuer{issuer}
				cfg.KeySource = DefaultKeyGenerator
				cfg.OCSP.DisableStapling = true
				storage := cfg.Storage
				previous := testIssuedCertResource(t, issuer, name, time.Now().Add(-time.Hour))
				renewed := testIssuedCertResource(t, issuer, name, time.Now())
				if err := cfg.saveCertResource(ctx, issuer, previous); err != nil {
					t.Fatal(err)
				}
				if err := storage.Store(ctx, StorageKeys.SitePrivateKey(issuer.key, name), renewed.PrivateKeyPEM); err != nil {
					t.Fatal(err)
				}
				wantCalls := 1
				if saving {
					wantCalls = 0
					cfg.Storage = lockHookStorage{storage, func() {
						if err := storage.Store(ctx, StorageKeys.SiteCert(issuer.key, name), renewed.CertificatePEM); err != nil {
							t.Error(err)
						}
					}}
				}

				var err error
				if onDemand {
					cfg.OnDemand = new(OnDemandConfig)
					_, err = cfg.getCertDuringHandshake(ctx, &tls.ClientHelloInfo{ServerName: name, Conn: testConn{}}, true)
				} else {
					err = cfg.ManageSync(ctx, []string{name})
				}
				if err != nil {
					t.Fatal(err)
				}
				if certs := cfg.certCache.getAllMatchingCerts(name); len(certs) != 1 {
					t.Errorf("got %d certificates in the cache, want 1", len(certs))
				}
				if issuer.issueCalls != wantCalls {
					t.Errorf("issued %d certificates, want %d", issuer.issueCalls, wantCalls)
				}
			})
		}
	}
}

// reloadTestIssuer issues locally-signed certificates using a throwaway CA,
// honors context cancellation, and invokes an optional hook on each Issue call.
type reloadTestIssuer struct {
	key     string
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	calls   atomic.Int32
	onIssue func(ctx context.Context, call int32) error
}

func newReloadTestIssuer(t *testing.T, key string, onIssue func(ctx context.Context, call int32) error) *reloadTestIssuer {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating test CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Reload Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("creating test CA cert: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parsing test CA cert: %v", err)
	}
	return &reloadTestIssuer{
		key:     key,
		ca:      ca,
		caKey:   caKey,
		onIssue: onIssue,
	}
}

func (i *reloadTestIssuer) IssuerKey() string { return i.key }

func (i *reloadTestIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	call := i.calls.Add(1)
	if i.onIssue != nil {
		if err := i.onIssue(ctx, call); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{
		SerialNumber:   big.NewInt(int64(call) + 1),
		NotBefore:      time.Now().Add(-time.Minute),
		NotAfter:       time.Now().Add(90 * 24 * time.Hour),
		DNSNames:       csr.DNSNames,
		IPAddresses:    csr.IPAddresses,
		EmailAddresses: csr.EmailAddresses,
		URIs:           csr.URIs,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, i.ca, csr.PublicKey, i.caKey)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{
		Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, nil
}

type loadCountingStorage struct {
	Storage
	loads atomic.Int32
}

func (s *loadCountingStorage) Load(ctx context.Context, key string) ([]byte, error) {
	s.loads.Add(1)
	return s.Storage.Load(ctx, key)
}

func waitManagedLoadsDone(t *testing.T, cache *Cache, domain string) {
	t.Helper()
	if !waitUntil(2*time.Second, func() bool {
		cache.managedLoadsMu.Lock()
		defer cache.managedLoadsMu.Unlock()
		return cache.managedLoads[domain] == nil
	}) {
		t.Fatalf("timed out waiting for managed load of %s to finish", domain)
	}
}

// TestManageAsyncReloadStartupRenewal is a regression test for
// https://github.com/caddyserver/certmagic/issues/464: a config reload that
// cancels the previous config's context while start-up renewal of an expired
// stored certificate is in flight must not strand the expired certificate
// until the next periodic maintenance pass.
func TestManageAsyncReloadStartupRenewal(t *testing.T) {
	const domain = "reload.example.test"

	newTestCache := func(t *testing.T) *Cache {
		t.Helper()
		cache := NewCache(CacheOptions{
			GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
			RenewCheckInterval: time.Hour,
			OCSPCheckInterval:  time.Hour,
			Logger:             defaultTestLogger,
		})
		t.Cleanup(cache.Stop)
		return cache
	}

	newCfg := func(cache *Cache, storage Storage, issuer Issuer) *Config {
		return New(cache, Config{
			Issuers:             []Issuer{issuer},
			Storage:             storage,
			OCSP:                OCSPConfig{DisableStapling: true},
			DisableARI:          true,
			DisableStorageCheck: true,
			Logger:              defaultTestLogger,
		})
	}

	t.Run("order_A_manage_before_cancel", func(t *testing.T) {
		storage := &FileStorage{Path: t.TempDir()}
		cache := newTestCache(t)

		firstStarted := make(chan struct{})
		issuer := newReloadTestIssuer(t, "reload-test", func(ctx context.Context, call int32) error {
			if call == 1 {
				close(firstStarted)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(3 * time.Second):
					return errors.New("timed out waiting for first renewal cancellation")
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
				return nil
			}
		})

		cfg1 := newCfg(cache, storage, issuer)
		cfg2 := newCfg(cache, storage, issuer)
		saveTestCertResource(t, cfg1, issuer, domain, time.Now().Add(-120*24*time.Hour))

		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()

		if err := cfg1.ManageAsync(ctx1, []string{domain}); err != nil {
			t.Fatalf("cfg1.ManageAsync: %v", err)
		}

		select {
		case <-firstStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for cfg1 startup renewal to start")
		}

		// Standard Caddy reload order: start new config before stopping old config.
		if err := cfg2.ManageAsync(ctx2, []string{domain}); err != nil {
			t.Fatalf("cfg2.ManageAsync: %v", err)
		}
		waitManagedLoadsDone(t, cache, domain)

		// Now stop the old config while its renewal is still in flight.
		cancel1()

		// The expired certificate must be renewed promptly without waiting for
		// the 1-hour maintenance interval.
		if !waitUntil(5*time.Second, func() bool {
			certs := cache.AllMatchingCertificates(domain)
			return len(certs) == 1 && !certs[0].Expired()
		}) {
			certs := cache.AllMatchingCertificates(domain)
			t.Fatalf("expired certificate was not renewed promptly after reload (order A); cached=%d, issueCalls=%d",
				len(certs), issuer.calls.Load())
		}
		if got := issuer.calls.Load(); got != 2 {
			t.Errorf("expected 2 issuer calls (1 canceled + 1 renewed), got %d", got)
		}
	})

	t.Run("order_B_cancel_before_manage", func(t *testing.T) {
		storage := &FileStorage{Path: t.TempDir()}
		cache := newTestCache(t)

		firstStarted := make(chan struct{})
		firstExited := make(chan struct{})
		issuer := newReloadTestIssuer(t, "reload-test", func(ctx context.Context, call int32) error {
			if call == 1 {
				close(firstStarted)
				defer close(firstExited)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(3 * time.Second):
					return errors.New("timed out waiting for first renewal cancellation")
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
				return nil
			}
		})

		cfg1 := newCfg(cache, storage, issuer)
		cfg2 := newCfg(cache, storage, issuer)
		saveTestCertResource(t, cfg1, issuer, domain, time.Now().Add(-120*24*time.Hour))

		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()

		if err := cfg1.ManageAsync(ctx1, []string{domain}); err != nil {
			t.Fatalf("cfg1.ManageAsync: %v", err)
		}

		select {
		case <-firstStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for cfg1 startup renewal to start")
		}

		// Stop the old config before starting the new config.
		cancel1()
		select {
		case <-firstExited:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for cfg1 renewal to exit after cancel")
		}

		certs := cache.AllMatchingCertificates(domain)
		if len(certs) != 1 || !certs[0].Expired() {
			t.Fatalf("precondition failed: expected 1 expired cached cert, got %d", len(certs))
		}

		if err := cfg2.ManageAsync(ctx2, []string{domain}); err != nil {
			t.Fatalf("cfg2.ManageAsync: %v", err)
		}

		if !waitUntil(5*time.Second, func() bool {
			certs := cache.AllMatchingCertificates(domain)
			return len(certs) == 1 && !certs[0].Expired()
		}) {
			certs := cache.AllMatchingCertificates(domain)
			t.Fatalf("expired certificate was not renewed promptly after reload (order B); cached=%d, issueCalls=%d",
				len(certs), issuer.calls.Load())
		}
		if got := issuer.calls.Load(); got != 2 {
			t.Errorf("expected 2 issuer calls (1 canceled + 1 renewed), got %d", got)
		}
	})

	t.Run("healthy_already_managed_no_redundant_renewal", func(t *testing.T) {
		storage := &loadCountingStorage{Storage: &FileStorage{Path: t.TempDir()}}
		cache := newTestCache(t)

		issuer := newReloadTestIssuer(t, "reload-test", nil)
		cfg1 := newCfg(cache, storage, issuer)
		cfg2 := newCfg(cache, storage, issuer)
		saveTestCertResource(t, cfg1, issuer, domain, time.Now().Add(-time.Hour))

		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()

		if err := cfg1.ManageAsync(ctx1, []string{domain}); err != nil {
			t.Fatalf("cfg1.ManageAsync: %v", err)
		}
		waitManagedLoadsDone(t, cache, domain)
		if !waitUntil(2*time.Second, func() bool {
			certs := cache.AllMatchingCertificates(domain)
			return len(certs) == 1 && !certs[0].Expired()
		}) {
			t.Fatal("timed out waiting for healthy cert to be cached")
		}

		loadsBeforeReload := storage.loads.Load()

		if err := cfg2.ManageAsync(ctx2, []string{domain}); err != nil {
			t.Fatalf("cfg2.ManageAsync: %v", err)
		}
		waitManagedLoadsDone(t, cache, domain)
		cancel1()

		// Give any unintended background job a moment to run.
		time.Sleep(100 * time.Millisecond)

		if got := issuer.calls.Load(); got != 0 {
			t.Errorf("expected 0 issuer calls for healthy already-managed cert on reload, got %d", got)
		}
		if got := storage.loads.Load(); got != loadsBeforeReload {
			t.Errorf("expected no extra storage reads on reload of healthy cert: before=%d, after=%d", loadsBeforeReload, got)
		}
	})
}

func TestManageAsyncCacheStopCancelsRenewal(t *testing.T) {
	const domain = "stop.example.test"

	storage := &FileStorage{Path: t.TempDir()}
	cache := NewCache(CacheOptions{
		GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
		RenewCheckInterval: time.Hour,
		OCSPCheckInterval:  time.Hour,
		Logger:             defaultTestLogger,
	})

	started := make(chan struct{})
	exited := make(chan error, 1)
	issuer := newReloadTestIssuer(t, "stop-test", func(ctx context.Context, _ int32) error {
		close(started)
		select {
		case <-ctx.Done():
			exited <- ctx.Err()
			return ctx.Err()
		case <-time.After(3 * time.Second):
			err := errors.New("in-flight renewal was not canceled by Cache.Stop")
			exited <- err
			return err
		}
	})

	cfg := New(cache, Config{
		Issuers:             []Issuer{issuer},
		Storage:             storage,
		OCSP:                OCSPConfig{DisableStapling: true},
		DisableARI:          true,
		DisableStorageCheck: true,
		Logger:              defaultTestLogger,
	})
	saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))

	// Use an uncanceled background context so only Cache.Stop() can cancel the renewal.
	if err := cfg.ManageAsync(context.Background(), []string{domain}); err != nil {
		t.Fatalf("ManageAsync: %v", err)
	}

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		cache.Stop()
		t.Fatal("timed out waiting for async renewal to start")
	}

	cache.Stop()

	select {
	case err := <-exited:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected renewal to be canceled by Cache.Stop, got: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for in-flight renewal to exit after Cache.Stop")
	}

	if !waitUntil(2*time.Second, func() bool {
		jm.mu.Lock()
		defer jm.mu.Unlock()
		return jm.activeWorkers == 0
	}) {
		t.Fatal("background renewal worker did not exit cleanly after Cache.Stop")
	}
}

func TestManageSyncRespectsContextCancellation(t *testing.T) {
	const domain = "sync-cancel.example.test"

	storage := &FileStorage{Path: t.TempDir()}
	cache := NewCache(CacheOptions{
		GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
		RenewCheckInterval: time.Hour,
		OCSPCheckInterval:  time.Hour,
		Logger:             defaultTestLogger,
	})
	defer cache.Stop()

	started := make(chan struct{})
	issuer := newReloadTestIssuer(t, "sync-cancel-test", func(ctx context.Context, _ int32) error {
		close(started)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
			return errors.New("ManageSync did not cancel on caller ctx")
		}
	})

	cfg := New(cache, Config{
		Issuers:             []Issuer{issuer},
		Storage:             storage,
		OCSP:                OCSPConfig{DisableStapling: true},
		DisableARI:          true,
		DisableStorageCheck: true,
		Logger:              defaultTestLogger,
	})
	saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		select {
		case <-started:
			cancel()
		case <-time.After(2 * time.Second):
		}
	}()

	err := cfg.ManageSync(ctx, []string{domain})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from ManageSync, got: %v", err)
	}
}

// TestQueueRenewalTaskSkipsActiveStartupRenewal verifies that periodic
// maintenance does not spawn a second overlapping renewal job while a start-up
// renewal from manageOne is active, and resumes renewing once the start-up
// renewal exits.
func TestQueueRenewalTaskSkipsActiveStartupRenewal(t *testing.T) {
	const domain = "dedup-maint.example.test"
	jobName := "renew_" + domain
	renewalRetrySchedule.clear(jobName)
	t.Cleanup(func() { renewalRetrySchedule.clear(jobName) })

	storage := &FileStorage{Path: t.TempDir()}
	cache := NewCache(CacheOptions{
		GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
		RenewCheckInterval: time.Hour,
		OCSPCheckInterval:  time.Hour,
		Logger:             defaultTestLogger,
	})
	defer cache.Stop()

	firstStarted := make(chan struct{})
	firstExited := make(chan struct{})
	issuer := newReloadTestIssuer(t, "dedup-maint-test", func(ctx context.Context, call int32) error {
		if call == 1 {
			close(firstStarted)
			defer close(firstExited)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(3 * time.Second):
				return errors.New("timed out waiting for startup renewal cancellation")
			}
		}
		return nil
	})

	cfg := New(cache, Config{
		Issuers:             []Issuer{issuer},
		Storage:             storage,
		OCSP:                OCSPConfig{DisableStapling: true},
		DisableARI:          true,
		DisableStorageCheck: true,
		Logger:              defaultTestLogger,
	})
	saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	if err := cfg.ManageAsync(ctx1, []string{domain}); err != nil {
		t.Fatalf("ManageAsync: %v", err)
	}
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for startup renewal to start")
	}

	certs := cache.AllMatchingCertificates(domain)
	if len(certs) != 1 {
		t.Fatalf("expected 1 cached cert, got %d", len(certs))
	}

	// Simulate a periodic maintenance tick while the start-up renewal is active.
	if err := cache.queueRenewalTask(context.Background(), certs[0], cfg); err != nil {
		t.Fatalf("queueRenewalTask: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	jm.mu.Lock()
	activeWhileRunning := jm.activeWorkers
	_, queuedByMaint := jm.names[jobName]
	jm.mu.Unlock()
	if activeWhileRunning != 1 || queuedByMaint {
		t.Fatalf("maintenance spawned overlapping job while startup renewal active: activeWorkers=%d, queuedByMaint=%v",
			activeWhileRunning, queuedByMaint)
	}

	// Cancel the start-up renewal and wait for it to clean up completely.
	cancel1()
	select {
	case <-firstExited:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for startup renewal to exit")
	}
	if !waitUntil(2*time.Second, func() bool {
		jm.mu.Lock()
		defer jm.mu.Unlock()
		return jm.activeWorkers == 0
	}) {
		t.Fatal("timed out waiting for startup renewal worker to exit")
	}

	// Once the start-up renewal is done, maintenance must be able to renew it.
	if err := cache.queueRenewalTask(context.Background(), certs[0], cfg); err != nil {
		t.Fatalf("queueRenewalTask after startup exit: %v", err)
	}
	if !waitUntil(3*time.Second, func() bool {
		certs := cache.AllMatchingCertificates(domain)
		return len(certs) == 1 && !certs[0].Expired()
	}) {
		t.Fatalf("maintenance did not renew cert after startup renewal exited; issueCalls=%d", issuer.calls.Load())
	}
	if got := issuer.calls.Load(); got != 2 {
		t.Errorf("expected 2 issuer calls (1 canceled startup + 1 maintenance), got %d", got)
	}
}

// TestManageAsyncReloadRevokedCertNoDuplicateOrKeyDeletion verifies that
// concurrent reloads on a non-expired revoked certificate do not cause
// duplicate CA issuance, duplicate cached certificates, or deletion of a
// newly issued private key on ocsp.KeyCompromise.
func TestManageAsyncReloadRevokedCertNoDuplicateOrKeyDeletion(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason int
	}{
		{name: "standard_revocation", reason: ocsp.Unspecified},
		{name: "key_compromise", reason: acme.ReasonKeyCompromise},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const domain = "revoked-reload.example.test"
			storage := &FileStorage{Path: t.TempDir()}
			cache := NewCache(CacheOptions{
				GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
				RenewCheckInterval: time.Hour,
				OCSPCheckInterval:  time.Hour,
				Logger:             defaultTestLogger,
			})
			defer cache.Stop()

			firstStarted := make(chan struct{})
			releaseFirst := make(chan struct{})
			issuer := newReloadTestIssuer(t, "revoked-test", func(ctx context.Context, call int32) error {
				if call == 1 {
					close(firstStarted)
					select {
					case <-releaseFirst:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(3 * time.Second):
						return errors.New("timed out waiting to release first forceRenew")
					}
				}
				return nil
			})

			newCfg := func() *Config {
				return New(cache, Config{
					Issuers:             []Issuer{issuer},
					Storage:             storage,
					OCSP:                OCSPConfig{DisableStapling: true},
					DisableARI:          true,
					DisableStorageCheck: true,
					Logger:              defaultTestLogger,
				})
			}

			cfg1 := newCfg()
			cfg2 := newCfg()

			// Seed a non-expired certificate in storage and cache it with Revoked OCSP status.
			saveTestCertResource(t, cfg1, issuer, domain, time.Now().Add(-time.Hour))
			revokedCert, err := cfg1.loadManagedCertificate(context.Background(), domain, storage)
			if err != nil {
				t.Fatalf("loadManagedCertificate: %v", err)
			}
			revokedCert.ocsp = &ocsp.Response{
				Status:           ocsp.Revoked,
				RevocationReason: tc.reason,
			}
			cache.cacheCertificate(revokedCert)

			ctx1, cancel1 := context.WithCancel(context.Background())
			defer cancel1()
			ctx2, cancel2 := context.WithCancel(context.Background())
			defer cancel2()

			if err := cfg1.ManageAsync(ctx1, []string{domain}); err != nil {
				t.Fatalf("cfg1.ManageAsync: %v", err)
			}
			select {
			case <-firstStarted:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for cfg1 forceRenew to start")
			}

			// Reload starts cfg2 while cfg1's forceRenew is in flight, and cfg1 completes first.
			if err := cfg2.ManageAsync(ctx2, []string{domain}); err != nil {
				t.Fatalf("cfg2.ManageAsync: %v", err)
			}
			waitManagedLoadsDone(t, cache, domain)
			// Give renew2 a moment to enter forceRenew and contend on the issuance lock.
			time.Sleep(50 * time.Millisecond)

			close(releaseFirst)

			if !waitUntil(5*time.Second, func() bool {
				jm.mu.Lock()
				defer jm.mu.Unlock()
				return jm.activeWorkers == 0
			}) {
				t.Fatal("timed out waiting for all forceRenew workers to finish")
			}

			if got := issuer.calls.Load(); got != 1 {
				t.Fatalf("expected exactly 1 CA issuance for concurrent revoked reload, got %d", got)
			}

			certs := cache.AllMatchingCertificates(domain)
			if len(certs) != 1 {
				t.Fatalf("expected exactly 1 cached certificate after revoked reload, got %d", len(certs))
			}
			if certs[0].hash == revokedCert.hash {
				t.Fatal("cached certificate was not replaced with renewed certificate")
			}

			// Verify the stored certificate and private key are intact and match the cached cert.
			storedRes, err := cfg2.loadCertResource(context.Background(), issuer, domain, storage)
			if err != nil {
				t.Fatalf("stored cert/key missing or unreadable after revoked reload: %v", err)
			}
			pair, err := tls.X509KeyPair(storedRes.CertificatePEM, storedRes.PrivateKeyPEM)
			if err != nil {
				t.Fatalf("stored certificate and private key do not form a valid pair: %v", err)
			}
			if hashCertificateChain(pair.Certificate) != certs[0].hash {
				t.Fatal("stored certificate does not match cached replacement certificate")
			}

			// Also verify a stale-snapshot forceRenew arriving right after storage was
			// updated (before cache replacement completes) neither moves the new key
			// nor triggers a second CA issuance.
			cache.cacheCertificate(revokedCert) // simulate C_old still present in cache
			if _, err := cfg2.forceRenew(ctx2, cfg2.Logger, revokedCert); err != nil {
				t.Fatalf("stale-snapshot forceRenew: %v", err)
			}
			if got := issuer.calls.Load(); got != 1 {
				t.Fatalf("stale-snapshot forceRenew triggered duplicate issuance: got %d calls, want 1", got)
			}
			storedAfterStale, err := cfg2.loadCertResource(context.Background(), issuer, domain, storage)
			if err != nil {
				t.Fatalf("stored cert/key deleted by stale-snapshot forceRenew: %v", err)
			}
			if !bytes.Equal(storedAfterStale.PrivateKeyPEM, storedRes.PrivateKeyPEM) {
				t.Fatal("newly issued private key in storage was modified or replaced by stale-snapshot forceRenew")
			}
			if certsAfter := cache.AllMatchingCertificates(domain); len(certsAfter) != 1 || certsAfter[0].hash != certs[0].hash {
				t.Fatalf("expected single replacement cert in cache after stale-snapshot forceRenew, got %d", len(certsAfter))
			}
		})
	}
}

type writeCountingStorage struct {
	Storage
	stores  atomic.Int32
	locks   atomic.Int32
	deletes atomic.Int32
}

func (s *writeCountingStorage) Store(ctx context.Context, key string, value []byte) error {
	s.stores.Add(1)
	return s.Storage.Store(ctx, key, value)
}

func (s *writeCountingStorage) Lock(ctx context.Context, name string) error {
	s.locks.Add(1)
	return s.Storage.Lock(ctx, name)
}

func (s *writeCountingStorage) Delete(ctx context.Context, key string) error {
	s.deletes.Add(1)
	return s.Storage.Delete(ctx, key)
}

// TestManageAsyncAfterCacheStopNoSideEffects verifies that ManageAsync called
// after Cache.Stop() does not perform storage writes, lock creation, or issuer calls.
func TestManageAsyncAfterCacheStopNoSideEffects(t *testing.T) {
	const domain = "stopped-cache.example.test"
	base := &FileStorage{Path: t.TempDir()}
	storage := &writeCountingStorage{Storage: base}
	cache := NewCache(CacheOptions{
		GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
		RenewCheckInterval: time.Hour,
		OCSPCheckInterval:  time.Hour,
		Logger:             defaultTestLogger,
	})

	issuer := newReloadTestIssuer(t, "stopped-test", nil)
	// Intentionally leave DisableStorageCheck=false so any checkStorage write is caught.
	cfg := New(cache, Config{
		Issuers:    []Issuer{issuer},
		Storage:    storage,
		OCSP:       OCSPConfig{DisableStapling: true},
		DisableARI: true,
		Logger:     defaultTestLogger,
	})
	saveTestCertResource(t, cfg, issuer, domain, time.Now().Add(-120*24*time.Hour))

	// Reset counters after seeding and stop the cache.
	storage.stores.Store(0)
	storage.locks.Store(0)
	storage.deletes.Store(0)
	cache.Stop()

	for range 5 {
		if err := cfg.ManageAsync(context.Background(), []string{domain}); err != nil {
			t.Fatalf("ManageAsync: %v", err)
		}
		waitManagedLoadsDone(t, cache, domain)
	}
	if !waitUntil(2*time.Second, func() bool {
		jm.mu.Lock()
		defer jm.mu.Unlock()
		return jm.activeWorkers == 0
	}) {
		t.Fatal("timed out waiting for job manager workers")
	}
	time.Sleep(50 * time.Millisecond)

	if got := issuer.calls.Load(); got != 0 {
		t.Errorf("expected 0 issuer calls after Cache.Stop, got %d", got)
	}
	if got := storage.stores.Load(); got != 0 {
		t.Errorf("expected 0 storage Store calls after Cache.Stop, got %d", got)
	}
	if got := storage.locks.Load(); got != 0 {
		t.Errorf("expected 0 storage Lock calls after Cache.Stop, got %d", got)
	}
}

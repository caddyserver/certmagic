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
	"testing"
	"time"

	"github.com/caddyserver/certmagic/internal/testutil"
	"github.com/mholt/acmez/v3/acme"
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

func TestCorruptPEMRecoveryMultipleIssuers(t *testing.T) {
	const name = "corrupt.example"

	t.Run("reobtains when primary issuer has corrupt PEM and fallback has none", func(t *testing.T) {
		ctx := t.Context()
		primary := &fakeIssuer{key: "primary"}
		fallback := &fakeIssuer{key: "fallback"}
		cfg, _, _, _ := testLocalCacheConfig(t)
		cfg.Issuers = []Issuer{primary, fallback}
		cfg.KeySource = DefaultKeyGenerator
		cfg.OCSP.DisableStapling = true

		// Seed corrupt certificate PEM under primary issuer.
		res := testIssuedCertResource(t, primary, name, time.Now())
		res.CertificatePEM = []byte("truncated pem")
		if err := cfg.saveCertResource(ctx, primary, res); err != nil {
			t.Fatal(err)
		}

		if cfg.storageHasMatchingCertResources(ctx, name) {
			t.Fatal("storageHasMatchingCertResources should be false for corrupt PEM with multiple issuers")
		}
		if err := cfg.ManageSync(ctx, []string{name}); err != nil {
			t.Fatalf("ManageSync should recover from corrupt PEM: %v", err)
		}
		if primary.issueCalls != 1 {
			t.Fatalf("expected primary issuer to issue 1 replacement cert, got %d", primary.issueCalls)
		}
		if certs := cfg.certCache.getAllMatchingCerts(name); len(certs) != 1 {
			t.Fatalf("got %d cached certs, want 1", len(certs))
		}
	})

	t.Run("falls back to healthy second issuer when first issuer has corrupt PEM", func(t *testing.T) {
		ctx := t.Context()
		primary := &fakeIssuer{key: "primary"}
		fallback := &fakeIssuer{key: "fallback"}
		cfg := newWithCache(new(Cache), Config{
			Storage: &FileStorage{Path: t.TempDir()},
			Issuers: []Issuer{primary, fallback},
			Logger:  defaultTestLogger,
		})

		corrupt := testIssuedCertResource(t, primary, name, time.Now())
		corrupt.CertificatePEM = []byte("not valid pem")
		if err := cfg.saveCertResource(ctx, primary, corrupt); err != nil {
			t.Fatal(err)
		}
		valid := testIssuedCertResource(t, fallback, name, time.Now())
		if err := cfg.saveCertResource(ctx, fallback, valid); err != nil {
			t.Fatal(err)
		}

		loaded, err := cfg.loadCertResourceAnyIssuer(ctx, name, cfg.Storage)
		if err != nil {
			t.Fatalf("loadCertResourceAnyIssuer: %v", err)
		}
		if loaded.issuerKey != fallback.IssuerKey() {
			t.Fatalf("loaded issuer %q, want %q", loaded.issuerKey, fallback.IssuerKey())
		}
	})

	t.Run("reloads from ground truth storage when local cache has corrupt PEM with multiple issuers", func(t *testing.T) {
		ctx := t.Context()
		primary := &fakeIssuer{key: "primary"}
		fallback := &fakeIssuer{key: "fallback"}
		cfg, _, _, localCache := testLocalCacheConfig(t)
		cfg.LocalCache = localCache
		cfg.Issuers = []Issuer{primary, fallback}
		cfg.OCSP.DisableStapling = true

		valid := testIssuedCertResource(t, primary, name, time.Now())
		if err := cfg.saveCertResource(ctx, primary, valid); err != nil {
			t.Fatal(err)
		}
		// Corrupt only the local cache copy.
		if err := cfg.LocalCache.Store(ctx, StorageKeys.SiteCert(primary.key, name), []byte("corrupt local")); err != nil {
			t.Fatal(err)
		}

		cert, err := cfg.CacheManagedCertificate(ctx, name)
		if err != nil {
			t.Fatalf("CacheManagedCertificate should recover from storage: %v", err)
		}
		if cert.Empty() {
			t.Fatal("expected non-empty recovered certificate")
		}
	})
}

func TestReusePrivateKeysRotatesOnKeyTypeMismatch(t *testing.T) {
	const name = "rotate-reuse.example"
	ctx := t.Context()
	issuer := &fakeIssuer{key: "local"}
	storage := &FileStorage{Path: t.TempDir()}

	// Obtain initial certificate with P-256.
	cfgP256 := newWithCache(new(Cache), Config{
		Storage:          storage,
		Issuers:          []Issuer{issuer},
		KeySource:        StandardKeyGenerator{KeyType: P256},
		ReusePrivateKeys: true,
		Logger:           defaultTestLogger,
	})
	if err := cfgP256.ObtainCertSync(ctx, name); err != nil {
		t.Fatal(err)
	}
	res1, err := cfgP256.loadCertResource(ctx, issuer, name, storage)
	if err != nil {
		t.Fatal(err)
	}
	key1, err := PEMDecodePrivateKey(res1.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ec, ok := key1.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P256() {
		t.Fatalf("initial key = %T, want P-256", key1)
	}

	// Upgrade KeySource to P-384 while keeping ReusePrivateKeys enabled:
	// renewal must rotate the mismatched P-256 key to P-384.
	cfgP384 := newWithCache(new(Cache), Config{
		Storage:          storage,
		Issuers:          []Issuer{issuer},
		KeySource:        StandardKeyGenerator{KeyType: P384},
		ReusePrivateKeys: true,
		Logger:           defaultTestLogger,
	})
	if err := cfgP384.RenewCertSync(ctx, name, true); err != nil {
		t.Fatal(err)
	}
	res2, err := cfgP384.loadCertResource(ctx, issuer, name, storage)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := PEMDecodePrivateKey(res2.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ec, ok := key2.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P384() {
		t.Fatalf("renewed key = %T, want P-384 after KeySource upgrade", key2)
	}

	// A subsequent renewal with matching P-384 KeySource must reuse key2.
	if err := cfgP384.RenewCertSync(ctx, name, true); err != nil {
		t.Fatal(err)
	}
	res3, err := cfgP384.loadCertResource(ctx, issuer, name, storage)
	if err != nil {
		t.Fatal(err)
	}
	key3, err := PEMDecodePrivateKey(res3.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !privateKeysSame(key2, key3) {
		t.Fatal("expected matching P-384 key to be reused on subsequent renewal")
	}

	// Obtain with an existing mismatched P-256 private key on disk must not reuse it.
	const obtainName = "obtain-mismatch.example"
	if err := storage.Store(ctx, StorageKeys.SitePrivateKey(issuer.key, obtainName), res1.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := cfgP384.ObtainCertSync(ctx, obtainName); err != nil {
		t.Fatal(err)
	}
	resObtained, err := cfgP384.loadCertResource(ctx, issuer, obtainName, storage)
	if err != nil {
		t.Fatal(err)
	}
	keyObtained, err := PEMDecodePrivateKey(resObtained.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ec, ok := keyObtained.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P384() {
		t.Fatalf("obtained key = %T, want P-384 (not reused P-256)", keyObtained)
	}
}

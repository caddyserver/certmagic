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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"reflect"
	"sync"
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
	issued     bool
	issueCalls int
	err        error
	issueFn    func(csr *x509.CertificateRequest) (*IssuedCertificate, error)
}

func (f *fakeIssuer) IssuerKey() string { return f.key }

func (f *fakeIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	f.issueCalls++
	if f.err != nil {
		return nil, f.err
	}
	f.issued = true
	if f.issueFn != nil {
		return f.issueFn(csr)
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

// deleteOnLockStorage wraps FileStorage and deletes the specified keys once
// when Lock is first called for targetLockKey, deterministically reproducing
// the startup race where storage cleanup removes expired certificate assets
// between renewCert's pre-lock check and loadCertResourceAnyIssuer.
type deleteOnLockStorage struct {
	*FileStorage
	mu            sync.Mutex
	targetLockKey string
	keysToDelete  []string
	deleted       bool
}

func (s *deleteOnLockStorage) Lock(ctx context.Context, key string) error {
	if err := s.FileStorage.Lock(ctx, key); err != nil {
		return err
	}
	s.mu.Lock()
	shouldDelete := !s.deleted && key == s.targetLockKey
	if shouldDelete {
		s.deleted = true
	}
	s.mu.Unlock()
	if shouldDelete {
		for _, k := range s.keysToDelete {
			_ = s.FileStorage.Delete(ctx, k)
		}
	}
	return nil
}

// loadErrStorage wraps FileStorage and injects a fixed error on Load for targetKey.
type loadErrStorage struct {
	*FileStorage
	targetKey string
	loadErr   error
}

func (s *loadErrStorage) Load(ctx context.Context, key string) ([]byte, error) {
	if key == s.targetKey {
		return nil, s.loadErr
	}
	return s.FileStorage.Load(ctx, key)
}

func TestRenewCertFallsBackToObtainWhenCleanedUpDuringLock(t *testing.T) {
	for _, tc := range []struct {
		name  string
		renew func(ctx context.Context, cfg *Config, domain string) error
	}{
		{
			name: "async",
			renew: func(ctx context.Context, cfg *Config, domain string) error {
				return cfg.RenewCertAsync(ctx, domain, false)
			},
		},
		{
			name: "sync",
			renew: func(ctx context.Context, cfg *Config, domain string) error {
				return cfg.RenewCertSync(ctx, domain, false)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			domain := "kit.test"
			baseStorage := &FileStorage{Path: t.TempDir()}
			issuer := &fakeIssuer{key: "local", certPEM: []byte("fresh certificate")}

			seedCfg := newWithCache(new(Cache), Config{
				Issuers: []Issuer{issuer},
				Storage: baseStorage,
				Logger:  defaultTestLogger,
			})
			if err := seedCfg.saveCertResource(ctx, issuer, CertificateResource{
				SANs:           []string{domain},
				CertificatePEM: []byte("expired certificate"),
				PrivateKeyPEM:  []byte("expired private key"),
				IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
				issuerKey:      issuer.IssuerKey(),
			}); err != nil {
				t.Fatalf("seeding certificate resource: %v", err)
			}

			racyStorage := &deleteOnLockStorage{
				FileStorage:   baseStorage,
				targetLockKey: seedCfg.lockKey(certIssueLockOp, domain),
				keysToDelete: []string{
					StorageKeys.SiteCert(issuer.IssuerKey(), domain),
					StorageKeys.SitePrivateKey(issuer.IssuerKey(), domain),
					StorageKeys.SiteMeta(issuer.IssuerKey(), domain),
				},
			}

			cfg := newWithCache(new(Cache), Config{
				Issuers: []Issuer{issuer},
				Storage: racyStorage,
				Logger:  defaultTestLogger,
			})

			if err := tc.renew(ctx, cfg, domain); err != nil {
				t.Fatalf("expected renewal to fall back to obtain after cleanup race, got error: %v", err)
			}
			if !issuer.issued || issuer.issueCalls != 1 {
				t.Fatalf("expected issuer.Issue to be called once, got issued=%v calls=%d", issuer.issued, issuer.issueCalls)
			}
			gotCert, err := baseStorage.Load(ctx, StorageKeys.SiteCert(issuer.IssuerKey(), domain))
			if err != nil {
				t.Fatalf("expected fresh certificate in storage: %v", err)
			}
			if !bytes.Equal(gotCert, []byte("fresh certificate")) {
				t.Fatalf("expected fresh certificate bytes, got %q", gotCert)
			}
		})
	}
}

func TestRenewCertOnceFallbackDoesNotLoopRetries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	domain := "kit.test"
	baseStorage := &FileStorage{Path: t.TempDir()}
	issuerErr := errors.New("issuer unavailable")
	issuer := &fakeIssuer{key: "local", err: issuerErr}

	seedCfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{issuer},
		Storage: baseStorage,
		Logger:  defaultTestLogger,
	})
	if err := seedCfg.saveCertResource(ctx, issuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: []byte("expired certificate"),
		PrivateKeyPEM:  []byte("expired private key"),
		IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding certificate resource: %v", err)
	}

	racyStorage := &deleteOnLockStorage{
		FileStorage:   baseStorage,
		targetLockKey: seedCfg.lockKey(certIssueLockOp, domain),
		keysToDelete: []string{
			StorageKeys.SiteCert(issuer.IssuerKey(), domain),
		},
	}

	cfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{issuer},
		Storage: racyStorage,
		Logger:  defaultTestLogger,
	})

	err := cfg.renewCertOnce(ctx, domain, false)
	if !errors.Is(err, issuerErr) {
		t.Fatalf("expected issuer error %v, got %v", issuerErr, err)
	}
	if issuer.issueCalls != 1 {
		t.Fatalf("expected renewCertOnce fallback to attempt issuance once, got %d calls", issuer.issueCalls)
	}
}

func TestRenewCertDoesNotFallbackOnNonNotExistStorageError(t *testing.T) {
	ctx := context.Background()
	domain := "kit.test"
	baseStorage := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local", certPEM: []byte("fresh certificate")}

	seedCfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{issuer},
		Storage: baseStorage,
		Logger:  defaultTestLogger,
	})
	if err := seedCfg.saveCertResource(ctx, issuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: []byte("expired certificate"),
		PrivateKeyPEM:  []byte("expired private key"),
		IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding certificate resource: %v", err)
	}

	permErr := errors.New("permission denied")
	errStorage := &loadErrStorage{
		FileStorage: baseStorage,
		targetKey:   StorageKeys.SiteCert(issuer.IssuerKey(), domain),
		loadErr:     permErr,
	}

	cfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{issuer},
		Storage: errStorage,
		Logger:  defaultTestLogger,
	})

	err := cfg.RenewCertSync(ctx, domain, false)
	if !errors.Is(err, permErr) {
		t.Fatalf("expected storage error %v, got %v", permErr, err)
	}
	if issuer.issueCalls != 0 {
		t.Fatalf("expected no obtain fallback on non-ErrNotExist error, got %d issue calls", issuer.issueCalls)
	}
}

func makeTestSelfSignedCert(t *testing.T, domain string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("creating cert: %v", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err = PEMEncodePrivateKey(priv)
	if err != nil {
		t.Fatalf("encoding key: %v", err)
	}
	return certPEM, keyPEM
}

// hookTryLockStorage runs onTryLock once before delegating TryLock for targetLockKey.
type hookTryLockStorage struct {
	*FileStorage
	mu            sync.Mutex
	targetLockKey string
	onTryLock     func()
	ran           bool
}

func (s *hookTryLockStorage) TryLock(ctx context.Context, key string) (bool, error) {
	s.mu.Lock()
	shouldRun := !s.ran && key == s.targetLockKey
	if shouldRun {
		s.ran = true
	}
	s.mu.Unlock()
	if shouldRun && s.onTryLock != nil {
		s.onTryLock()
	}
	return s.FileStorage.TryLock(ctx, key)
}

func TestDeleteExpiredCertsSkipsLockedRenewal(t *testing.T) {
	ctx := context.Background()
	domain := "kit.test"
	storage := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local"}

	expiredCertPEM, expiredKeyPEM := makeTestSelfSignedCert(t, domain, time.Now().Add(-60*24*time.Hour), time.Now().Add(-46*24*time.Hour))
	cfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{issuer},
		Storage: storage,
		Logger:  defaultTestLogger,
	})
	if err := cfg.saveCertResource(ctx, issuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: expiredCertPEM,
		PrivateKeyPEM:  expiredKeyPEM,
		IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding expired cert: %v", err)
	}

	lockKey := cfg.lockKey(certIssueLockOp, domain)
	if err := acquireLock(ctx, storage, lockKey); err != nil {
		t.Fatalf("acquiring renewal lock: %v", err)
	}
	defer func() { _ = releaseLock(ctx, storage, lockKey) }()

	if err := CleanStorage(ctx, storage, CleanStorageOptions{
		Logger:                 defaultTestLogger,
		ExpiredCerts:           true,
		ExpiredCertGracePeriod: 14 * 24 * time.Hour,
	}); err != nil {
		t.Fatalf("CleanStorage failed: %v", err)
	}

	if !cfg.storageHasCertResources(ctx, issuer, domain) {
		t.Fatalf("expected CleanStorage to skip expired cert whose renewal lock is held, but assets were deleted")
	}
}

func TestDeleteExpiredCertsReverifiesUnderLockAfterRenewal(t *testing.T) {
	ctx := context.Background()
	domain := "kit.test"
	baseStorage := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local"}

	expiredCertPEM, expiredKeyPEM := makeTestSelfSignedCert(t, domain, time.Now().Add(-60*24*time.Hour), time.Now().Add(-46*24*time.Hour))
	freshCertPEM, freshKeyPEM := makeTestSelfSignedCert(t, domain, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour))

	cfg := newWithCache(new(Cache), Config{
		Issuers: []Issuer{issuer},
		Storage: baseStorage,
		Logger:  defaultTestLogger,
	})
	if err := cfg.saveCertResource(ctx, issuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: expiredCertPEM,
		PrivateKeyPEM:  expiredKeyPEM,
		IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding expired cert: %v", err)
	}

	hookedStorage := &hookTryLockStorage{
		FileStorage:   baseStorage,
		targetLockKey: cfg.lockKey(certIssueLockOp, domain),
		onTryLock: func() {
			if err := cfg.saveCertResource(ctx, issuer, CertificateResource{
				SANs:           []string{domain},
				CertificatePEM: freshCertPEM,
				PrivateKeyPEM:  freshKeyPEM,
				IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
				issuerKey:      issuer.IssuerKey(),
			}); err != nil {
				t.Errorf("saving renewed cert before TryLock: %v", err)
			}
		},
	}

	if err := CleanStorage(ctx, hookedStorage, CleanStorageOptions{
		Logger:                 defaultTestLogger,
		ExpiredCerts:           true,
		ExpiredCertGracePeriod: 14 * 24 * time.Hour,
	}); err != nil {
		t.Fatalf("CleanStorage failed: %v", err)
	}

	if !cfg.storageHasCertResources(ctx, issuer, domain) {
		t.Fatalf("expected CleanStorage to preserve freshly renewed cert after under-lock re-verification")
	}
	gotCert, err := baseStorage.Load(ctx, StorageKeys.SiteCert(issuer.IssuerKey(), domain))
	if err != nil {
		t.Fatalf("loading preserved cert: %v", err)
	}
	if !bytes.Equal(gotCert, freshCertPEM) {
		t.Fatalf("expected preserved cert to be the renewed certificate")
	}
}

type barrierRaceStorage struct {
	*FileStorage
	targetLockKey string
	mu            sync.Mutex
	pausedOnce    bool
	renewAtLock   chan struct{}
	allowRenew    chan struct{}
}

func (s *barrierRaceStorage) Lock(ctx context.Context, key string) error {
	if key == s.targetLockKey {
		s.mu.Lock()
		shouldPause := !s.pausedOnce
		if shouldPause {
			s.pausedOnce = true
		}
		s.mu.Unlock()
		if shouldPause {
			close(s.renewAtLock)
			select {
			case <-s.allowRenew:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	return s.FileStorage.Lock(ctx, key)
}

type siteDirLockAuditStorage struct {
	*FileStorage
	targetLockKey    string
	targetSiteKey    string
	mu               sync.Mutex
	lockHeld         bool
	sawSiteDirDelete bool
	deletedUnderLock bool
	tryLockErr       error
}

func (s *siteDirLockAuditStorage) TryLock(ctx context.Context, key string) (bool, error) {
	if s.tryLockErr != nil && key == s.targetLockKey {
		return false, s.tryLockErr
	}
	ok, err := s.FileStorage.TryLock(ctx, key)
	if err != nil || !ok {
		return ok, err
	}
	if key == s.targetLockKey {
		s.mu.Lock()
		s.lockHeld = true
		s.mu.Unlock()
	}
	return true, nil
}

func (s *siteDirLockAuditStorage) Unlock(ctx context.Context, key string) error {
	if key == s.targetLockKey {
		s.mu.Lock()
		s.lockHeld = false
		s.mu.Unlock()
	}
	return s.FileStorage.Unlock(ctx, key)
}

func (s *siteDirLockAuditStorage) Delete(ctx context.Context, key string) error {
	if key == s.targetSiteKey {
		s.mu.Lock()
		s.sawSiteDirDelete = true
		s.deletedUnderLock = s.lockHeld
		s.mu.Unlock()
	}
	return s.FileStorage.Delete(ctx, key)
}

func TestDeleteExpiredCertsDeletesSiteDirUnderLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	domain := "sitedir.test"
	issuer := &fakeIssuer{key: "local"}
	storage := &siteDirLockAuditStorage{
		FileStorage:   &FileStorage{Path: t.TempDir()},
		targetLockKey: certIssueLockOp + "_" + domain,
		targetSiteKey: StorageKeys.CertsSitePrefix(issuer.IssuerKey(), domain),
	}

	expiredCertPEM, expiredKeyPEM := makeTestSelfSignedCert(t, domain, time.Now().Add(-60*24*time.Hour), time.Now().Add(-46*24*time.Hour))
	cfg := &Config{
		Issuers: []Issuer{issuer},
		Storage: storage,
		Logger:  defaultTestLogger,
	}
	if err := cfg.saveCertResource(ctx, issuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: expiredCertPEM,
		PrivateKeyPEM:  expiredKeyPEM,
		IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding expired cert: %v", err)
	}

	if err := CleanStorage(ctx, storage, CleanStorageOptions{
		Logger:                 defaultTestLogger,
		ExpiredCerts:           true,
		ExpiredCertGracePeriod: 14 * 24 * time.Hour,
	}); err != nil {
		t.Fatalf("CleanStorage failed: %v", err)
	}

	storage.mu.Lock()
	sawDelete := storage.sawSiteDirDelete
	underLock := storage.deletedUnderLock
	stillLocked := storage.lockHeld
	storage.mu.Unlock()

	if !sawDelete {
		t.Fatalf("expected CleanStorage to delete empty site directory %s", storage.targetSiteKey)
	}
	if !underLock {
		t.Fatalf("expected site directory %s to be deleted while holding %s lock", storage.targetSiteKey, storage.targetLockKey)
	}
	if stillLocked {
		t.Fatalf("expected lock %s to be released after CleanStorage", storage.targetLockKey)
	}
	if storage.Exists(ctx, storage.targetSiteKey) {
		t.Fatalf("expected site directory %s to be removed", storage.targetSiteKey)
	}
}

func TestDeleteExpiredCertsPropagatesContextCancellationOnTryLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	domain := "cancel-trylock.test"
	issuer := &fakeIssuer{key: "local"}
	storage := &siteDirLockAuditStorage{
		FileStorage:   &FileStorage{Path: t.TempDir()},
		targetLockKey: certIssueLockOp + "_" + domain,
		targetSiteKey: StorageKeys.CertsSitePrefix(issuer.IssuerKey(), domain),
		tryLockErr:    context.Canceled,
	}

	expiredCertPEM, expiredKeyPEM := makeTestSelfSignedCert(t, domain, time.Now().Add(-60*24*time.Hour), time.Now().Add(-46*24*time.Hour))
	cfg := &Config{
		Issuers: []Issuer{issuer},
		Storage: storage,
		Logger:  defaultTestLogger,
	}
	if err := cfg.saveCertResource(ctx, issuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: expiredCertPEM,
		PrivateKeyPEM:  expiredKeyPEM,
		IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding expired cert: %v", err)
	}

	err := deleteExpiredCerts(ctx, storage, defaultTestLogger, 14*24*time.Hour)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from deleteExpiredCerts, got: %v", err)
	}
	if !cfg.storageHasCertResources(ctx, issuer, domain) {
		t.Fatalf("expected certificate assets to remain intact when TryLock returns context.Canceled")
	}
}

func TestManageOneAndCleanStorageRaceReplacesExpiredCertInCache(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	domain := "kit.test"
	storage := &barrierRaceStorage{
		FileStorage:   &FileStorage{Path: t.TempDir()},
		targetLockKey: certIssueLockOp + "_" + domain,
		renewAtLock:   make(chan struct{}),
		allowRenew:    make(chan struct{}),
	}

	expiredCertPEM, expiredKeyPEM := makeTestSelfSignedCert(t, domain, time.Now().Add(-60*24*time.Hour), time.Now().Add(-46*24*time.Hour))
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating test CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	issuer := &fakeIssuer{
		key: "local",
		issueFn: func(csr *x509.CertificateRequest) (*IssuedCertificate, error) {
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: domain},
				DNSNames:     csr.DNSNames,
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(30 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, csr.PublicKey, caKey)
			if err != nil {
				return nil, err
			}
			return &IssuedCertificate{
				Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			}, nil
		},
	}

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
	if err := cfg.saveCertResource(ctx, issuer, CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: expiredCertPEM,
		PrivateKeyPEM:  expiredKeyPEM,
		IssuerData:     mustJSON(acme.Certificate{URL: "https://local.example/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding expired cert: %v", err)
	}

	// Start startup management asynchronously (matching ManageAsync -> RenewCertAsync).
	// manageOne loads the expired cert into certCache and enqueues RenewCertAsync.
	if err := cfg.manageOne(ctx, domain, true); err != nil {
		t.Fatalf("manageOne(async=true) failed: %v", err)
	}

	// Wait deterministically until RenewCertAsync reaches Lock(issue_cert_<domain>).
	select {
	case <-storage.renewAtLock:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for RenewCertAsync to reach issuance lock")
	}

	// Now run CleanStorage while the expired cert is cached and RenewCertAsync is
	// paused right before acquiring the lock. CleanStorage removes the expired assets
	// and empty site directory.
	cleanErr := CleanStorage(ctx, storage, CleanStorageOptions{
		Logger:                 defaultTestLogger,
		ExpiredCerts:           true,
		ExpiredCertGracePeriod: 14 * 24 * time.Hour,
	})
	close(storage.allowRenew)
	if cleanErr != nil {
		t.Fatalf("CleanStorage failed: %v", cleanErr)
	}

	// Wait deterministically for the async renewal fallback to obtain and reload
	// the fresh certificate into certCache.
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

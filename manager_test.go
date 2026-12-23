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
	"reflect"
	"testing"
	"time"

	"github.com/caddyserver/certmagic/internal/testutil"
	"github.com/mholt/acmez/v3/acme"
)

func TestSaveCertResource(t *testing.T) {
	ctx := t.Context()
	am := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	policy := Policy{Issuers: []Issuer{am}}
	mgr := newTestManager(t, Options{Policy: policy})

	domain := "example.com"
	cert := CertificateResource{
		SANs:           []string{domain},
		PrivateKeyPEM:  []byte("private key"),
		CertificatePEM: []byte("certificate"),
		IssuerData:     mustJSON(acme.Certificate{URL: "https://example.com/cert"}),
		issuerKey:      am.IssuerKey(),
	}

	if err := mgr.saveCertResource(ctx, &policy, am.IssuerKey(), cert); err != nil {
		t.Fatalf("saveCertResource: %v", err)
	}

	siteData, err := mgr.loadCertResource(ctx, &policy, am, "", domain, mgr.groundTruthStorageFor(&policy))
	if err != nil {
		t.Fatalf("loadCertResource: %v", err)
	}
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte("\t"), []byte(""))
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte("\n"), []byte(""))
	siteData.IssuerData = bytes.ReplaceAll(siteData.IssuerData, []byte(" "), []byte(""))
	if !reflect.DeepEqual(cert, siteData) {
		t.Errorf("got %+v, want %+v", siteData, cert)
	}
}

type mockStorageWithLease struct {
	*FileStorage
	renewCalled  bool
	renewError   error
	lastLockKey  string
	lastDuration time.Duration
}

func (m *mockStorageWithLease) RenewLockLease(_ context.Context, lockKey string, leaseDuration time.Duration) error {
	m.renewCalled = true
	m.lastLockKey = lockKey
	m.lastDuration = leaseDuration
	return m.renewError
}

func TestRenewLockLeaseDuration(t *testing.T) {
	ctx := t.Context()
	mockStorage := &mockStorageWithLease{FileStorage: &FileStorage{Path: t.TempDir()}}
	mgr := newTestManager(t, Options{Storage: mockStorage})

	_ = mgr.renewLockLease(ctx, mockStorage, "test-lock", 0)
	testutil.RequireEqual(t, retryIntervals[0]+defaultPollTimeout, mockStorage.lastDuration)

	_ = mgr.renewLockLease(ctx, mockStorage, "test-lock", 999)
	testutil.RequireEqual(t, maxRetryDuration+defaultPollTimeout, mockStorage.lastDuration)
	testutil.RequireEqual(t, true, mockStorage.renewCalled)
}

func TestRenewLockLeaseWithoutInterface(t *testing.T) {
	storage := &FileStorage{Path: t.TempDir()}
	mgr := newTestManager(t, Options{Storage: storage})
	testutil.RequireNoError(t, mgr.renewLockLease(t.Context(), storage, "test-lock", 0))
}

func mustJSON(val any) []byte {
	result, err := json.Marshal(val)
	if err != nil {
		panic("marshaling JSON: " + err.Error())
	}
	return result
}

type fakeIssuer struct {
	key        string
	certPEM    []byte
	issueCalls int
	err        error
}

func (f *fakeIssuer) IssuerKey() string { return f.key }

func (f *fakeIssuer) Issue(_ context.Context, req IssueRequest) (*IssuedCertificate, error) {
	f.issueCalls++
	if f.err != nil {
		return nil, f.err
	}
	csr := req.CSR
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
	return &IssuedCertificate{Chain: CertificateChain{ChainPEM: f.certPEM}}, nil
}

func TestRenewCertObtainsWhenIssuerChanged(t *testing.T) {
	ctx := t.Context()
	const domain = "example.com"
	storage := &FileStorage{Path: t.TempDir()}

	oldIssuer := &fakeIssuer{key: "old-issuer"}
	newIssuer := &fakeIssuer{key: "new-issuer"}

	seedPolicy := Policy{Issuers: []Issuer{oldIssuer}}
	seedMgr := newTestManager(t, Options{Storage: storage, Policy: seedPolicy})
	if err := seedMgr.saveCertResource(ctx, &seedPolicy, oldIssuer.IssuerKey(), CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: []byte("old issuer certificate"),
		PrivateKeyPEM:  []byte("old issuer private key"),
		IssuerData:     mustJSON(acme.Certificate{URL: "https://old.example/cert"}),
		issuerKey:      oldIssuer.IssuerKey(),
	}); err != nil {
		t.Fatalf("seeding old certificate resource: %v", err)
	}

	newPolicy := Policy{Issuers: []Issuer{newIssuer}}
	mgr := newTestManager(t, Options{Storage: storage, Policy: newPolicy})
	spec := mgr.specsForPolicy(ctx, &newPolicy)[0]
	if mgr.storageHasCertResourcesAnyIssuer(ctx, &newPolicy, spec, domain) {
		t.Fatal("precondition failed: new issuer unexpectedly already has assets")
	}

	if _, err := mgr.Renew(ctx, domain); err != nil {
		t.Fatalf("Renew after issuer change should obtain a new certificate: %v", err)
	}
	if newIssuer.issueCalls == 0 {
		t.Error("expected new issuer to issue a certificate")
	}
	if !mgr.storageHasCertResourcesAnyIssuer(ctx, &newPolicy, spec, domain) {
		t.Errorf("expected certificate resources under new issuer %q", newIssuer.IssuerKey())
	}
}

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
		run     func(*Manager, context.Context, string) error
		wantErr error
	}{
		{"sync", func(m *Manager, ctx context.Context, d string) error { _, err := m.Renew(ctx, d); return err }, nil},
		{"async", func(m *Manager, ctx context.Context, d string) error {
			_, err := m.Renew(ctx, d, WithRenewAsync())
			return err
		}, nil},
		{"single attempt", func(m *Manager, ctx context.Context, d string) error {
			p, _ := m.policyFor(ctx, d)
			return m.renewCertOnce(ctx, p, m.specsForPolicy(ctx, p)[0], d, false)
		}, issuerErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			const domain = "kit.test"
			base := &FileStorage{Path: t.TempDir()}
			issuer := &fakeIssuer{key: "local", err: tc.wantErr}
			locks := 0
			wrappedStorage := renewalStorage{Storage: base, beforeLock: func(key string) error {
				if key == certIssueLockOp+"_"+domain {
					locks++
					return base.Delete(ctx, StorageKeys.CertsSitePrefix(issuer.key, domain))
				}
				return nil
			}}
			policy := Policy{Issuers: []Issuer{issuer}}
			mgr := newTestManager(t, Options{Storage: base, Policy: policy})
			saveTestCertResource(t, mgr, &policy, issuer, domain, time.Now().Add(-120*24*time.Hour))
			mgr.Reconfigure(ReconfigureOptions{Storage: wrappedStorage})

			if err := tc.run(mgr, ctx, domain); !errors.Is(err, tc.wantErr) {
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
	policy := Policy{Issuers: []Issuer{issuer}}
	mgr := newTestManager(t, Options{Storage: base, Policy: policy})
	saveTestCertResource(t, mgr, &policy, issuer, domain, time.Now())

	permErr := errors.New("permission denied")
	mgr.Reconfigure(ReconfigureOptions{
		Storage: renewalStorage{Storage: base, afterLoad: func(key string) error {
			if key == StorageKeys.SiteCert(issuer.key, domain) {
				return permErr
			}
			return nil
		}},
	})
	if _, err := mgr.Renew(t.Context(), domain); !errors.Is(err, permErr) || issuer.issueCalls != 0 {
		t.Fatalf("got %v and %d issuance attempts, want storage error and no issuance", err, issuer.issueCalls)
	}
}

func TestDeleteExpiredCertsLocksFolderDuringDeletion(t *testing.T) {
	const domain = "kit.test"
	base := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local"}
	policy := Policy{Issuers: []Issuer{issuer}}
	mgr := newTestManager(t, Options{Storage: base, Policy: policy})
	saveTestCertResource(t, mgr, &policy, issuer, domain, time.Now().Add(-120*24*time.Hour))
	fresh := testIssuedCertResource(t, issuer, domain, time.Now())
	mgr.Reconfigure(ReconfigureOptions{Storage: trySaveStorage{base}})

	var saveErr error
	storage := renewalStorage{Storage: base, beforeDelete: func() {
		saveErr = mgr.saveCertResource(t.Context(), &policy, issuer.key, fresh)
	}}
	if err := deleteExpiredCerts(t.Context(), newLockTracker(), storage, defaultTestLogger, 14*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(saveErr, errFolderLocked) {
		t.Fatalf("save during cleanup: got %v, want lock contention", saveErr)
	}
	if err := mgr.saveCertResource(t.Context(), &policy, issuer.key, fresh); err != nil {
		t.Fatal(err)
	}
	assertCertResourceStored(t, base, issuer, domain)
}

func TestDeleteExpiredCertsRechecksBeforeDelete(t *testing.T) {
	ctx := t.Context()
	const domain = "kit.test"
	base := &FileStorage{Path: t.TempDir()}
	issuer := &fakeIssuer{key: "local"}
	policy := Policy{Issuers: []Issuer{issuer}}
	mgr := newTestManager(t, Options{Storage: base, Policy: policy})
	saveTestCertResource(t, mgr, &policy, issuer, domain, time.Now().Add(-120*24*time.Hour))
	fresh := testIssuedCertResource(t, issuer, domain, time.Now().Add(-time.Hour))
	certKey := StorageKeys.SiteCert(issuer.key, domain)
	replaced := false
	storage := renewalStorage{Storage: base, afterLoad: func(key string) error {
		if key == certKey && !replaced {
			replaced = true
			return mgr.saveCertResource(ctx, &policy, issuer.key, fresh)
		}
		return nil
	}}
	if err := deleteExpiredCerts(ctx, newLockTracker(), storage, defaultTestLogger, 14*24*time.Hour); err != nil {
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
	policy := Policy{Issuers: []Issuer{issuer}, OCSP: OCSPConfig{DisableStapling: true}}
	mgr := newTestManager(t, Options{Storage: storage, Policy: policy})
	saveTestCertResource(t, mgr, &policy, issuer, domain, time.Now().Add(-120*24*time.Hour))

	if err := mgr.manageOne(ctx, &policy, domain, true); err != nil {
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

	if !waitUntil(5*time.Second, func() bool {
		certs := mgr.MatchingCertificates(domain)
		return len(certs) > 0 && !certs[0].Expired()
	}) {
		t.Fatalf("timed out waiting for cache to replace expired cert for %s", domain)
	}
	spec := mgr.specsForPolicy(ctx, &policy)[0]
	if !mgr.storageHasCertResourcesAnyIssuer(ctx, &policy, spec, domain) {
		t.Fatal("expected all 3 certificate assets to remain intact in storage")
	}
}

type lockHookStorage struct {
	Storage
	onLock func()
}

func (s lockHookStorage) Lock(ctx context.Context, name string) error {
	err := s.Storage.Lock(ctx, name)
	s.onLock()
	return err
}

func TestMismatchedKeyInStorage(t *testing.T) {
	const name = "example.com"
	for _, onDemand := range []bool{false, true} {
		for _, saving := range []bool{false, true} {
			t.Run(fmt.Sprintf("on demand=%t/still saving=%t", onDemand, saving), func(t *testing.T) {
				ctx := t.Context()
				issuer := &fakeIssuer{key: "local"}
				base := &FileStorage{Path: t.TempDir()}
				policy := Policy{
					Issuers: []Issuer{issuer},
					OCSP:    OCSPConfig{DisableStapling: true},
				}
				mgr := newTestManager(t, Options{Storage: base, Policy: policy})
				previous := testIssuedCertResource(t, issuer, name, time.Now().Add(-time.Hour))
				renewed := testIssuedCertResource(t, issuer, name, time.Now())
				if err := mgr.saveCertResource(ctx, &policy, issuer.key, previous); err != nil {
					t.Fatal(err)
				}
				if err := base.Store(ctx, StorageKeys.SitePrivateKey(issuer.key, name), renewed.PrivateKeyPEM); err != nil {
					t.Fatal(err)
				}
				wantCalls := 1
				if saving {
					wantCalls = 0
					mgr.Reconfigure(ReconfigureOptions{
						Storage: lockHookStorage{base, func() {
							if err := base.Store(ctx, StorageKeys.SiteCert(issuer.key, name), renewed.CertificatePEM); err != nil {
								t.Error(err)
							}
						}},
					})
				}

				var err error
				if onDemand {
					policy.OnDemand = new(OnDemandPolicy)
					mgr.Reconfigure(ReconfigureOptions{Policy: &policy})
					_, err = mgr.getCertDuringHandshake(ctx, &policy, &tls.ClientHelloInfo{ServerName: name, Conn: testConn{}}, true)
				} else {
					err = mgr.Manage(ctx, []string{name})
				}
				if err != nil {
					t.Fatal(err)
				}
				if certs := mgr.getAllMatchingCerts(name); len(certs) != 1 {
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
		policy := Policy{
			Issuers: []Issuer{primary, fallback},
			OCSP:    OCSPConfig{DisableStapling: true},
		}
		mgr := newTestManager(t, Options{Policy: policy})

		res := testIssuedCertResource(t, primary, name, time.Now())
		res.CertificatePEM = []byte("truncated pem")
		if err := mgr.saveCertResource(ctx, &policy, primary.key, res); err != nil {
			t.Fatal(err)
		}

		spec := mgr.specsForPolicy(ctx, &policy)[0]
		if mgr.storageHasMatchingCertResources(ctx, &policy, spec, name) {
			t.Fatal("storageHasMatchingCertResources should be false for corrupt PEM with multiple issuers")
		}
		if err := mgr.Manage(ctx, []string{name}); err != nil {
			t.Fatalf("Manage should recover from corrupt PEM: %v", err)
		}
		if primary.issueCalls != 1 {
			t.Fatalf("expected primary issuer to issue 1 replacement cert, got %d", primary.issueCalls)
		}
		if certs := mgr.getAllMatchingCerts(name); len(certs) != 1 {
			t.Fatalf("got %d cached certs, want 1", len(certs))
		}
	})

	t.Run("falls back to healthy second issuer when first issuer has corrupt PEM", func(t *testing.T) {
		ctx := t.Context()
		primary := &fakeIssuer{key: "primary"}
		fallback := &fakeIssuer{key: "fallback"}
		policy := Policy{Issuers: []Issuer{primary, fallback}}
		mgr := newTestManager(t, Options{Policy: policy})

		corrupt := testIssuedCertResource(t, primary, name, time.Now())
		corrupt.CertificatePEM = []byte("not valid pem")
		if err := mgr.saveCertResource(ctx, &policy, primary.key, corrupt); err != nil {
			t.Fatal(err)
		}
		valid := testIssuedCertResource(t, fallback, name, time.Now())
		if err := mgr.saveCertResource(ctx, &policy, fallback.key, valid); err != nil {
			t.Fatal(err)
		}

		spec := mgr.specsForPolicy(ctx, &policy)[0]
		loaded, err := mgr.loadCertResourceAnyIssuer(ctx, &policy, spec, name, mgr.storageFor(&policy))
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
		localCache := &FileStorage{Path: t.TempDir()}
		policy := Policy{
			Issuers: []Issuer{primary, fallback},
			OCSP:    OCSPConfig{DisableStapling: true},
		}
		mgr := newTestManager(t, Options{LocalCache: localCache, Policy: policy})

		valid := testIssuedCertResource(t, primary, name, time.Now())
		if err := mgr.saveCertResource(ctx, &policy, primary.key, valid); err != nil {
			t.Fatal(err)
		}
		if err := localCache.Store(ctx, StorageKeys.SiteCert(primary.key, name), []byte("corrupt local")); err != nil {
			t.Fatal(err)
		}

		cert, err := mgr.CacheManagedCertificate(ctx, name)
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

	p256Policy := Policy{
		Issuers:          []Issuer{issuer},
		KeyType:          P256,
		ReusePrivateKeys: true,
	}
	mgr := newTestManager(t, Options{Storage: storage, Policy: p256Policy})
	if err := mgr.Obtain(ctx, name); err != nil {
		t.Fatal(err)
	}
	res1, err := mgr.loadCertResource(ctx, &p256Policy, issuer, "", name, storage)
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

	// Hot-reconfigure to P-384 while keeping ReusePrivateKeys enabled.
	p384Policy := Policy{
		Issuers:          []Issuer{issuer},
		KeyType:          P384,
		ReusePrivateKeys: true,
	}
	mgr.Reconfigure(ReconfigureOptions{Policy: &p384Policy})
	if _, err := mgr.Renew(ctx, name, WithForce()); err != nil {
		t.Fatal(err)
	}
	res2, err := mgr.loadCertResource(ctx, &p384Policy, issuer, "", name, storage)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := PEMDecodePrivateKey(res2.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ec, ok := key2.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P384() {
		t.Fatalf("renewed key = %T, want P-384 after KeyType upgrade", key2)
	}

	if _, err := mgr.Renew(ctx, name, WithForce()); err != nil {
		t.Fatal(err)
	}
	res3, err := mgr.loadCertResource(ctx, &p384Policy, issuer, "", name, storage)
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

	const obtainName = "obtain-mismatch.example"
	if err := storage.Store(ctx, StorageKeys.SitePrivateKey(issuer.key, obtainName), res1.PrivateKeyPEM); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Obtain(ctx, obtainName); err != nil {
		t.Fatal(err)
	}
	resObtained, err := mgr.loadCertResource(ctx, &p384Policy, issuer, "", obtainName, storage)
	if err != nil {
		t.Fatal(err)
	}
	keyObtained, err := PEMDecodePrivateKey(resObtained.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if ec, ok := keyObtained.(*ecdsa.PrivateKey); !ok || ec.Curve != elliptic.P384() {
		t.Fatalf("obtained key = %T, want P-384", keyObtained)
	}
}

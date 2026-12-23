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

type failingIssuer struct {
	calls atomic.Int32
	err   error
}

func (fi *failingIssuer) Issue(context.Context, IssueRequest) (*IssuedCertificate, error) {
	fi.calls.Add(1)
	return nil, fi.err
}

func (fi *failingIssuer) IssuerKey() string { return "failing_test_issuer" }

func TestQueueRenewalTaskPacesRetriesItself(t *testing.T) {
	const domain = "example.com"
	issuer := &failingIssuer{err: fmt.Errorf("simulated DNS-01 challenge failure")}

	policy := Policy{
		Issuers:          []Issuer{issuer},
		DisableARI:       true,
		ReusePrivateKeys: true,
		OCSP:             OCSPConfig{DisableStapling: true},
	}
	mgr := newTestManager(t, Options{Policy: policy})
	spec := mgr.specsForPolicy(t.Context(), &policy)[0]

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-60 * 24 * time.Hour),
		NotAfter:     time.Now().Add(-1 * time.Hour),
	}
	leaf, priv, certPEM := mustIssueTestCertificate(t, tmpl, nil, nil)
	privPEM, err := PEMEncodePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}

	certRes := CertificateResource{
		SANs:           []string{domain},
		CertificatePEM: certPEM,
		PrivateKeyPEM:  privPEM,
		issuerKey:      issuer.IssuerKey(),
	}
	ctx := t.Context()
	if err := mgr.saveCertResource(ctx, &policy, issuer.IssuerKey(), certRes); err != nil {
		t.Fatal(err)
	}

	oldCert := Certificate{
		Names:     []string{domain},
		managed:   true,
		issuerKey: issuer.IssuerKey(),
	}
	oldCert.Leaf = leaf

	jobName := renewalJobName(domain, "")

	// Tick 1: makes one attempt, then backs off.
	mgr.queueRenewalTask(ctx, &policy, spec, oldCert)
	if !waitUntil(time.Second, func() bool { return issuer.calls.Load() == 1 }) {
		t.Fatalf("expected 1 issuance attempt after tick 1, got %d", issuer.calls.Load())
	}
	if !waitUntil(time.Second, func() bool { return !mgr.backoff.readyFor(jobName) }) {
		t.Fatal("expected renewal name to be backing off after failed attempt")
	}

	// Tick 2: immediately after tick 1 -> must NOT attempt again.
	mgr.queueRenewalTask(ctx, &policy, spec, oldCert)
	time.Sleep(50 * time.Millisecond)
	if got := issuer.calls.Load(); got != 1 {
		t.Fatalf("expected still 1 attempt during backoff, got %d", got)
	}

	// Simulate backoff elapsing.
	mgr.backoff.mu.Lock()
	if st, ok := mgr.backoff.state[jobName]; ok {
		st.nextAttempt = time.Now().Add(-time.Millisecond)
	} else {
		t.Fatal("expected backoff state recorded")
	}
	mgr.backoff.mu.Unlock()

	// Tick 3: retries.
	mgr.queueRenewalTask(ctx, &policy, spec, oldCert)
	if !waitUntil(time.Second, func() bool { return issuer.calls.Load() == 2 }) {
		t.Fatalf("expected second attempt after backoff elapsed, got %d", issuer.calls.Load())
	}
}

func TestMaintenanceReleasesReadLockOnPanic(t *testing.T) {
	const wantPanic = "PolicyForSubject panic"

	for _, tc := range []struct {
		name string
		scan func(*Manager)
	}{
		{"renew", func(m *Manager) { _ = m.RenewManagedCertificates(context.Background()) }},
		{"ocsp", func(m *Manager) { m.updateOCSPStaples(context.Background()) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr := newTestManager(t, Options{
				PolicyForSubject: func(context.Context, string) (*Policy, error) { panic(wantPanic) },
			})
			mgr.cacheCertificate(Certificate{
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
				tc.scan(mgr)
			}()

			if !mgr.cacheMu.TryLock() {
				t.Fatal("cache lock was not released after scan panicked")
			}
			mgr.cacheMu.Unlock()
		})
	}
}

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

func cleanRaceSetup(t *testing.T, domain string) (*emptyListingStorage, *Manager, *Policy, Issuer, CleanStorageOptions) {
	t.Helper()
	issuer := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	siteKey := StorageKeys.CertsSitePrefix(issuer.IssuerKey(), domain)
	fileStorage := &FileStorage{Path: t.TempDir()}
	if err := os.MkdirAll(fileStorage.Filename(siteKey), 0o700); err != nil {
		t.Fatal(err)
	}
	storage := &emptyListingStorage{FileStorage: fileStorage, watch: siteKey}
	policy := Policy{Issuers: []Issuer{issuer}}
	mgr := newTestManager(t, Options{Storage: storage, Policy: policy})
	return storage, mgr, &policy, issuer, CleanStorageOptions{Logger: defaultTestLogger, ExpiredCerts: true}
}

func TestCleanStorageDeletesEmptySiteFolder(t *testing.T) {
	ctx := t.Context()
	storage, _, _, _, opts := cleanRaceSetup(t, "example.com")
	if err := CleanStorage(ctx, storage, opts); err != nil {
		t.Fatal(err)
	}
	if storage.Exists(ctx, storage.watch) {
		t.Errorf("expected empty site folder %s to be deleted", storage.watch)
	}
}

func TestCleanStorageKeepsSiteFolderFilledAfterItWasListedEmpty(t *testing.T) {
	ctx := t.Context()
	const domain = "example.com"
	storage, mgr, policy, issuer, opts := cleanRaceSetup(t, domain)

	storage.nth = 2
	storage.hook = func() { saveTestCertResource(t, mgr, policy, issuer, domain, time.Now()) }

	if err := CleanStorage(ctx, storage, opts); err != nil {
		t.Fatal(err)
	}
	if storage.seen.Load() < storage.nth {
		t.Fatalf("expected cleaner to list site folder at least %d times, got %d", storage.nth, storage.seen.Load())
	}
	assertCertResourceStored(t, storage, issuer, domain)
}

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
	ctx := t.Context()
	const domain = "example.com"
	storage, mgr, policy, issuer, opts := cleanRaceSetup(t, domain)
	certRes := testIssuedCertResource(t, issuer, domain, time.Now())
	mgr.Reconfigure(ReconfigureOptions{Storage: trySaveStorage{storage.FileStorage}})

	var saveErr error
	storage.beforeDelete = func() {
		saveErr = mgr.saveCertResource(ctx, policy, issuer.IssuerKey(), certRes)
	}
	if err := CleanStorage(ctx, storage, opts); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(saveErr, errFolderLocked) {
		t.Fatalf("save during deletion returned %v, want folder lock contention", saveErr)
	}
	if err := mgr.saveCertResource(ctx, policy, issuer.IssuerKey(), certRes); err != nil {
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
			t.Errorf("expected %s to exist in storage", key)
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
			p := &Policy{
				DisableARI: tc.disableARI,
				RenewAt:    func([]*x509.Certificate) time.Time { return tc.at },
			}
			cert := Certificate{Certificate: tls.Certificate{Leaf: leaf}, ari: acme.RenewalInfo{SelectedTime: tc.ari}}
			if got := cert.NeedsRenewal(p); got != tc.want {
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

func (i *policyIssuer) Issue(_ context.Context, req IssueRequest) (*IssuedCertificate, error) {
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(int64(i.calls.Add(1))),
		DNSNames:     req.CSR.DNSNames,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, i.ca, req.CSR.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{Chain: CertificateChain{ChainPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}}, nil
}

func TestRenewAtKeyRotation(t *testing.T) {
	for _, mode := range []string{"maintenance", "on-demand"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				defer time.Sleep(2 * lockFreshnessInterval)
				ctx := t.Context()
				name := mode + ".example"
				ca, key, _ := mustIssueTestCertificate(t, &x509.Certificate{
					SerialNumber:          big.NewInt(100),
					NotBefore:             time.Now().Add(-time.Hour),
					NotAfter:              time.Now().Add(365 * 24 * time.Hour),
					IsCA:                  true,
					BasicConstraintsValid: true,
					KeyUsage:              x509.KeyUsageCertSign,
				}, nil, nil)
				issuer := &policyIssuer{ca: ca, key: key}
				at := time.Now().Add(48 * time.Hour)
				policy := Policy{
					Issuers: []Issuer{issuer},
					KeyType: P384,
					OCSP:    OCSPConfig{DisableStapling: true},
					RenewAt: func(chain []*x509.Certificate) time.Time {
						if k, ok := chain[0].PublicKey.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
							return at
						}
						return time.Time{}
					},
				}
				if mode == "on-demand" {
					policy.OnDemand = &OnDemandPolicy{}
				}
				mgr := newTestManager(t, Options{Policy: policy})

				res := testIssuedCertResource(t, issuer, name, time.Now().Add(-time.Hour))
				later := at.Add(30 * 24 * time.Hour)
				res.IssuerData = mustJSON(acme.Certificate{RenewalInfo: &acme.RenewalInfo{SelectedTime: later, RetryAfter: &later}})
				if err := mgr.saveCertResource(ctx, &policy, issuer.IssuerKey(), res); err != nil {
					t.Fatal(err)
				}
				if _, err := mgr.CacheManagedCertificate(ctx, name); err != nil {
					t.Fatal(err)
				}
				check := func() {
					t.Helper()
					before := issuer.calls.Load()
					if err := mgr.RenewManagedCertificates(ctx); err != nil {
						t.Fatal(err)
					}
					synctest.Wait()
					if mode == "on-demand" {
						if issuer.calls.Load() != before {
							t.Fatal("maintenance renewed an on-demand certificate")
						}
						if _, err := mgr.GetCertificateWithContext(ctx, &tls.ClientHelloInfo{ServerName: name}); err != nil {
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
				certs := mgr.MatchingCertificates(name)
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
	issuer := new(policyIssuer)
	policy := Policy{
		Issuers: []Issuer{issuer},
		OCSP:    OCSPConfig{DisableStapling: true},
	}
	mgr := newTestManager(t, Options{Policy: policy})

	now := time.Now()
	if err := mgr.saveCertResource(ctx, &policy, issuer.IssuerKey(), testIssuedCertResource(t, issuer, name, now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	old, err := mgr.CacheManagedCertificate(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	policy.RenewAt = func(chain []*x509.Certificate) time.Time {
		if chain[0].Equal(old.Leaf) {
			return now
		}
		return time.Time{}
	}
	mgr.Reconfigure(ReconfigureOptions{Policy: &policy})

	if err := mgr.saveCertResource(ctx, &policy, issuer.IssuerKey(), testIssuedCertResource(t, issuer, name, now)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RenewManagedCertificates(ctx); err != nil {
		t.Fatal(err)
	}
	certs := mgr.MatchingCertificates(name)
	if len(certs) != 1 || certs[0].Leaf.Equal(old.Leaf) || issuer.calls.Load() != 0 {
		t.Fatal("expected to reload peer's replacement without issuing")
	}
}

func TestRenewAtReplacementStillMatches(t *testing.T) {
	now := time.Now()
	at := now.Add(-time.Hour)
	p := &Policy{RenewAt: func([]*x509.Certificate) time.Time { return at }}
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
		if got := cert.NeedsRenewal(p); got != tc.want {
			t.Errorf("NotBefore %v after scheduled time: NeedsRenewal = %v, want %v", tc.notBefore.Sub(at), got, tc.want)
		}
	}
}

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

	p := &Policy{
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
	mgr := newTestManager(t, Options{Policy: *p})

	p256Cert, err := makeCertificate(p256InterChainPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !p256Cert.NeedsRenewal(p) {
		t.Fatal("expected P-384 leaf with P-256 intermediate to need renewal")
	}
	if _, _, needs := mgr.managedCertNeedsRenewal(p, CertificateResource{CertificatePEM: p256InterChainPEM}, false); !needs {
		t.Fatal("expected managedCertNeedsRenewal=true for P-256 intermediate chain")
	}

	p384Cert, err := makeCertificate(p384InterChainPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if p384Cert.NeedsRenewal(p) {
		t.Fatal("expected P-384 leaf with P-384 intermediate not to need renewal")
	}
	if _, _, needs := mgr.managedCertNeedsRenewal(p, CertificateResource{CertificatePEM: p384InterChainPEM}, false); needs {
		t.Fatal("expected managedCertNeedsRenewal=false for P-384 intermediate chain")
	}
}

type ariTestIssuer struct{ fakeIssuer }

func (*ariTestIssuer) GetRenewalInfo(_ context.Context, _ IssuerEnv, cert Certificate) (acme.RenewalInfo, error) {
	ari, retryAfter := cert.ari, time.Now().Add(6*time.Hour)
	ari.RetryAfter = &retryAfter
	return ari, nil
}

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
			policy := Policy{
				Issuers:            []Issuer{issuer},
				OCSP:               OCSPConfig{DisableStapling: true},
				RenewalWindowRatio: DefaultRenewalWindowRatio,
			}
			mgr := newTestManager(t, Options{Policy: policy})
			save := func(id string, age, retryAfter time.Duration) {
				t.Helper()
				issued := time.Now().Add(-age)
				res := testIssuedCertResource(t, issuer, name, issued)
				ari := acme.RenewalInfo{UniqueIdentifier: id, SelectedTime: issued.Add(60 * day)}
				ari.SuggestedWindow.Start, ari.SuggestedWindow.End = issued.Add(59*day), issued.Add(61*day)
				next := time.Now().Add(retryAfter)
				ari.RetryAfter = &next
				res.IssuerData = mustJSON(acme.Certificate{RenewalInfo: &ari})
				if err := mgr.saveCertResource(t.Context(), &policy, issuer.IssuerKey(), res); err != nil {
					t.Fatal(err)
				}
			}

			save("old", 50*day, -time.Minute)
			old, err := mgr.CacheManagedCertificate(t.Context(), name)
			if err != nil {
				t.Fatal(err)
			}
			save("new", tc.storedAge, 6*time.Hour)
			if err := mgr.RenewManagedCertificates(t.Context()); err != nil {
				t.Fatal(err)
			}

			certs := mgr.getAllMatchingCerts(name)
			if len(certs) != 1 {
				t.Fatalf("expected 1 cert in cache, got %d", len(certs))
			}
			wantID := "old"
			if tc.wantReplaced {
				wantID = "new"
			}
			if replaced := certs[0].hash != old.hash; replaced != tc.wantReplaced || certs[0].ari.UniqueIdentifier != wantID {
				t.Errorf("got replaced=%t with renewal info of %s", replaced, certs[0].ari.UniqueIdentifier)
			}
		})
	}
}

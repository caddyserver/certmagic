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
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/crypto/ocsp"
)

func testLocalCacheManager(t *testing.T) (*Manager, *Policy, *ACMEIssuer, *recordingStorage, *FileStorage) {
	t.Helper()
	am := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	storage := &recordingStorage{Storage: &FileStorage{Path: t.TempDir()}}
	localCache := &FileStorage{Path: t.TempDir()}
	policy := Policy{
		Issuers: []Issuer{am},
		OCSP:    OCSPConfig{DisableStapling: true},
	}
	mgr := newTestManager(t, Options{
		Storage: storage,
		Policy:  policy,
	})
	return mgr, &policy, am, storage, localCache
}

func testCertResource(issuer Issuer, domain string) CertificateResource {
	return CertificateResource{
		SANs:           []string{domain},
		PrivateKeyPEM:  []byte("private key"),
		CertificatePEM: []byte("certificate"),
		IssuerData:     mustJSON(acme.Certificate{URL: "https://example.com/cert"}),
		issuerKey:      issuer.IssuerKey(),
	}
}

func testIssuedCertResource(t *testing.T, issuer Issuer, domain string, notBefore time.Time) CertificateResource {
	t.Helper()
	_, key, certPEM := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(notBefore.Unix()),
		Subject:               pkix.Name{CommonName: domain},
		DNSNames:              []string{domain},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, nil)
	keyPEM, err := PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatalf("encoding private key: %v", err)
	}
	res := testCertResource(issuer, domain)
	res.CertificatePEM = certPEM
	res.PrivateKeyPEM = keyPEM
	return res
}

func simulateTornWrite(t *testing.T, mgr *Manager, p *Policy, issuer Issuer, localCache Storage, domain string) CertificateResource {
	t.Helper()
	ctx := context.Background()
	now := time.Now()

	if err := mgr.saveCertResource(ctx, p, issuer.IssuerKey(), testIssuedCertResource(t, issuer, domain, now.Add(-60*24*time.Hour))); err != nil {
		t.Fatal(err)
	}

	renewed := testIssuedCertResource(t, issuer, domain, now)
	mgr.Reconfigure(ReconfigureOptions{ClearLocalCache: true})
	if err := mgr.saveCertResource(ctx, p, issuer.IssuerKey(), renewed); err != nil {
		t.Fatal(err)
	}
	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache})

	if err := localCache.Store(ctx, StorageKeys.SiteCert(issuer.IssuerKey(), domain), renewed.CertificatePEM); err != nil {
		t.Fatal(err)
	}
	return renewed
}

func TestLocalCache(t *testing.T) {
	ctx := t.Context()
	const domain = "example.com"

	mgr, p, am, storage, localCache := testLocalCacheManager(t)
	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache})
	certKey := StorageKeys.SiteCert(am.IssuerKey(), domain)
	saved := testIssuedCertResource(t, am, domain, time.Now())

	if err := mgr.saveCertResource(ctx, p, am.IssuerKey(), saved); err != nil {
		t.Fatal(err)
	}

	storage.calls = nil
	certRes, err := mgr.loadCertResource(ctx, p, am, "", domain, mgr.cachedStorageFor(p))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(certRes.CertificatePEM, saved.CertificatePEM) {
		t.Error("expected saved certificate to be loaded")
	}
	if len(storage.calls) > 0 {
		t.Errorf("expected no storage calls, got: %v", storage.calls)
	}

	if err := storage.Store(ctx, certKey, []byte("renewed certificate")); err != nil {
		t.Fatal(err)
	}

	certRes, err = mgr.loadCertResource(ctx, p, am, "", domain, mgr.groundTruthStorageFor(p))
	if err != nil {
		t.Fatal(err)
	}
	if string(certRes.CertificatePEM) != "renewed certificate" {
		t.Errorf("got %q, want 'renewed certificate'", certRes.CertificatePEM)
	}
	cached, err := localCache.Load(ctx, certKey)
	if err != nil {
		t.Fatal(err)
	}
	if string(cached) != "renewed certificate" {
		t.Errorf("expected local cache refreshed, got %q", cached)
	}

	if err := mgr.deleteSiteAssets(ctx, p, am.IssuerKey(), domain); err != nil {
		t.Fatal(err)
	}
	if localCache.Exists(ctx, certKey) {
		t.Errorf("expected %s evicted from local cache", certKey)
	}
}

func TestLocalCacheTornWrite(t *testing.T) {
	ctx := t.Context()
	const domain = "example.com"

	mgr, p, am, storage, localCache := testLocalCacheManager(t)
	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache})
	renewed := simulateTornWrite(t, mgr, p, am, localCache, domain)

	cert, err := mgr.CacheManagedCertificate(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := makeCertificate(renewed.CertificatePEM, renewed.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert.Leaf.Raw, expected.Leaf.Raw) {
		t.Error("expected renewed certificate to be loaded")
	}

	for key, want := range map[string][]byte{
		StorageKeys.SiteCert(am.IssuerKey(), domain):       renewed.CertificatePEM,
		StorageKeys.SitePrivateKey(am.IssuerKey(), domain): renewed.PrivateKeyPEM,
	} {
		cached, err := localCache.Load(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cached, want) {
			t.Errorf("expected %s in local cache to be renewed", key)
		}
	}
	storage.calls = nil
	if _, err := mgr.CacheManagedCertificate(ctx, domain); err != nil {
		t.Fatal(err)
	}
	if len(storage.calls) > 0 {
		t.Errorf("expected no storage calls after recovery, got: %v", storage.calls)
	}
}

func TestLocalCacheStaleCertRenewedByPeer(t *testing.T) {
	ctx := t.Context()
	const domain = "example.com"
	now := time.Now()

	mgr, p, preferred, storage, localCache := testLocalCacheManager(t)
	fallback := &ACMEIssuer{CA: "https://fallback.example.com/acme/directory"}
	p.Issuers = []Issuer{preferred, fallback}
	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache, Policy: p})

	for issuer, issued := range map[Issuer]time.Time{preferred: now.Add(-100 * 24 * time.Hour), fallback: now.Add(-30 * 24 * time.Hour)} {
		if err := mgr.saveCertResource(ctx, p, issuer.IssuerKey(), testIssuedCertResource(t, issuer, domain, issued)); err != nil {
			t.Fatal(err)
		}
	}

	renewed := testIssuedCertResource(t, preferred, domain, now)
	mgr.Reconfigure(ReconfigureOptions{ClearLocalCache: true})
	if err := mgr.saveCertResource(ctx, p, preferred.IssuerKey(), renewed); err != nil {
		t.Fatal(err)
	}
	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache})

	cert, err := mgr.CacheManagedCertificate(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := makeCertificate(renewed.CertificatePEM, renewed.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert.Leaf.Raw, expected.Leaf.Raw) {
		t.Error("expected renewed certificate from preferred issuer")
	}

	storage.calls = nil
	if _, err = mgr.CacheManagedCertificate(ctx, domain); err != nil {
		t.Fatal(err)
	}
	if len(storage.calls) > 0 {
		t.Errorf("expected no storage calls once local cache caught up, got: %v", storage.calls)
	}
}

func TestLocalCacheUnknownDomainLoadedOnce(t *testing.T) {
	ctx := t.Context()
	mgr, _, _, storage, localCache := testLocalCacheManager(t)
	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache})

	if _, err := mgr.CacheManagedCertificate(ctx, "not-in-storage.example.com"); err == nil {
		t.Fatal("expected error caching unknown certificate")
	}
	loads := 0
	for _, call := range storage.calls {
		if call.name == "Load" {
			loads++
		}
	}
	if loads != 1 {
		t.Errorf("expected a single load, got %d: %v", loads, storage.calls)
	}
}

func TestLocalCacheOCSPStaple(t *testing.T) {
	ctx := t.Context()
	now := time.Now().Add(-1 * time.Hour)

	issuerCert, issuerKey, issuerPEM := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test issuer"},
		NotBefore:             now,
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, nil)

	issuedCert, issuedKey, issuedPEM := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cached.example"},
		DNSNames:     []string{"cached.example"},
		NotBefore:    now,
		NotAfter:     now.Add(30 * 24 * time.Hour),
		OCSPServer:   []string{"http://ocsp.example.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, issuerCert, issuerKey)

	issuedKeyPEM, err := PEMEncodePrivateKey(issuedKey)
	if err != nil {
		t.Fatal(err)
	}
	bundle := append(append([]byte{}, issuedPEM...), issuerPEM...)

	response, err := ocsp.CreateResponse(issuerCert, issuerCert, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: issuedCert.SerialNumber,
		ThisUpdate:   now.UTC(),
		NextUpdate:   now.Add(24 * time.Hour).UTC(),
	}, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	responder := startOCSPResponder(t, map[string][]byte{
		issuedCert.SerialNumber.String(): response,
	})
	t.Cleanup(responder.Close)

	mgr, p, _, storage, localCache := testLocalCacheManager(t)
	p.OCSP = OCSPConfig{ResponderOverrides: map[string]string{"http://ocsp.example.test": responder.URL}}
	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache, Policy: p})

	cert, err := makeCertificate(issuedPEM, issuedKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := stapleOCSP(ctx, p.OCSP, mgr.cachedStorageFor(p), &cert, bundle, defaultTestLogger); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert.Certificate.OCSPStaple, response) {
		t.Fatal("expected OCSP response stapled")
	}

	storage.calls = nil
	cert, err = makeCertificate(issuedPEM, issuedKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := stapleOCSP(ctx, p.OCSP, mgr.cachedStorageFor(p), &cert, bundle, defaultTestLogger); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cert.Certificate.OCSPStaple, response) {
		t.Error("expected OCSP response stapled from local cache")
	}
	if len(storage.calls) > 0 {
		t.Errorf("expected no storage calls, got: %v", storage.calls)
	}
}

func TestWarmLocalCache(t *testing.T) {
	ctx := t.Context()
	const domain = "example.com"

	mgr, p, am, storage, localCache := testLocalCacheManager(t)
	if err := mgr.saveCertResource(ctx, p, am.IssuerKey(), testIssuedCertResource(t, am, domain, time.Now())); err != nil {
		t.Fatal(err)
	}
	if err := mgr.WarmLocalCache(ctx, domain); err == nil {
		t.Error("expected error warming without local cache")
	}

	mgr.Reconfigure(ReconfigureOptions{LocalCache: localCache})
	if err := mgr.WarmLocalCache(ctx, domain); err != nil {
		t.Fatal(err)
	}

	storage.calls = nil
	if _, err := mgr.loadCertResource(ctx, p, am, "", domain, mgr.cachedStorageFor(p)); err != nil {
		t.Fatal(err)
	}
	if len(storage.calls) > 0 {
		t.Errorf("expected no storage calls after warming, got: %v", storage.calls)
	}

	if err := mgr.WarmLocalCache(ctx, "not-in-storage.example.com"); err == nil {
		t.Error("expected error warming unknown domain")
	}
}

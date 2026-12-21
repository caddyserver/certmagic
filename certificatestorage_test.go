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
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"path"
	"sync"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// The test backend publishes snapshots under a mutex. FileStorage supplies
// locking and a directory listing for the logical assets used by cleanup.
type resourceBackend struct {
	beforeFolderLock func()
	*FileStorage
	mu                          sync.Mutex
	resources                   map[string]CertificateResource
	saves, loads, deletes       int
	saveErr, loadErr, deleteErr error
}

func (s *resourceBackend) Lock(ctx context.Context, key string) error {
	if s.beforeFolderLock != nil {
		fn := s.beforeFolderLock
		s.beforeFolderLock = nil
		fn()
	}
	return s.FileStorage.Lock(ctx, key)
}

func newResourceBackend(t *testing.T) *resourceBackend {
	return &resourceBackend{FileStorage: &FileStorage{Path: t.TempDir()}, resources: make(map[string]CertificateResource)}
}

func (s *resourceBackend) StoreCertificateResource(ctx context.Context, key string, res CertificateResource) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves++
	if s.saveErr != nil {
		return s.saveErr
	}
	if err := storeResource(ctx, s.FileStorage, key, res); err != nil {
		return err
	}
	res.issuerKey = "" // private field is unavailable to plugins
	s.resources[key] = res
	return nil
}

func (s *resourceBackend) LoadCertificateResource(ctx context.Context, key string) (CertificateResource, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	if s.loadErr != nil {
		return CertificateResource{}, s.loadErr
	}
	res, ok := s.resources[key]
	if !ok {
		return CertificateResource{}, fs.ErrNotExist
	}
	return res, nil
}

func (s *resourceBackend) DeleteCertificateResource(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deletes++
	if s.deleteErr != nil {
		return s.deleteErr
	}
	crt, priv, meta := StorageKeys.CertificateResourceKeys(key)
	for _, k := range []string{crt, priv, meta} {
		if err := s.FileStorage.Delete(ctx, k); err != nil {
			return err
		}
	}
	delete(s.resources, key)
	return nil
}

// Reject any attempt to use individual mutations for complete resources.
func (s *resourceBackend) Store(ctx context.Context, key string, value []byte) error {
	switch path.Ext(key) {
	case ".crt", ".json", ".key":
		panic("unexpected per-asset store: " + key)
	}
	return s.FileStorage.Store(ctx, key, value)
}
func (s *resourceBackend) Delete(ctx context.Context, key string) error {
	switch path.Ext(key) {
	case ".crt", ".json", ".key":
		panic("unexpected per-asset delete: " + key)
	}
	return s.FileStorage.Delete(ctx, key)
}

type resourceIssuer struct{}

func (resourceIssuer) IssuerKey() string                                      { return "test-ca" }
func (resourceIssuer) Revoke(context.Context, CertificateResource, int) error { return nil }
func (resourceIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: csr.DNSNames, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, csr.PublicKey, ca)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

func TestCertificateStorageLifecycle(t *testing.T) {
	ctx := t.Context()
	const name = "example.com"
	backend := newResourceBackend(t)
	iss := resourceIssuer{}
	cfg := newWithCache(new(Cache), Config{Storage: backend, Issuers: []Issuer{iss}, Logger: defaultTestLogger})
	if err := cfg.ObtainCertSync(ctx, name); err != nil {
		t.Fatal(err)
	}
	if backend.saves != 1 {
		t.Fatalf("got %d initial saves", backend.saves)
	}
	load := func() CertificateResource {
		t.Helper()
		before := backend.loads
		res, err := cfg.loadCertResource(ctx, iss, name, cfg.groundTruthStorage())
		if err != nil {
			t.Fatal(err)
		}
		if backend.loads != before+1 || res.issuerKey != iss.IssuerKey() {
			t.Fatal("expected one snapshot with restored issuer")
		}
		if _, err := tls.X509KeyPair(res.CertificatePEM, res.PrivateKeyPEM); err != nil {
			t.Fatal(err)
		}
		return res
	}
	first := load()
	if err := cfg.RenewCertSync(ctx, name, true); err != nil {
		t.Fatal(err)
	}
	second := load()
	if backend.saves != 2 || bytes.Equal(first.PrivateKeyPEM, second.PrivateKeyPEM) {
		t.Fatal("renewal did not replace the key pair")
	}
	failure := errors.New("backend unavailable")
	backend.saveErr = failure
	if err := cfg.RenewCertSync(ctx, name, true); err == nil {
		t.Fatal("failed save reported success")
	}
	if !bytes.Equal(load().CertificatePEM, second.CertificatePEM) {
		t.Fatal("lost previous certificate")
	}
	backend.loadErr = failure
	if _, err := cfg.loadCertResource(ctx, iss, name, cfg.groundTruthStorage()); !errors.Is(err, failure) {
		t.Fatalf("load: %v", err)
	}
	backend.loadErr = nil
	backend.deleteErr = failure
	if err := cfg.RevokeCert(ctx, name, 0, true); err == nil {
		t.Fatal("failed delete reported success")
	}
	backend.deleteErr = nil
	if err := cfg.RevokeCert(ctx, name, 0, true); err != nil {
		t.Fatal(err)
	}
	if backend.deletes != 2 || cfg.storageHasCertResources(ctx, iss, name) {
		t.Fatal("revocation did not remove the resource")
	}
}

func TestCertificateStorageCache(t *testing.T) {
	for _, mode := range []string{"remote", "local", "both"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			cfg, iss, _, local := testLocalCacheConfig(t)
			cfg.LocalCache = local
			remote, cache := newResourceBackend(t), newResourceBackend(t)
			if mode != "local" {
				cfg.Storage = remote
			}
			if mode != "remote" {
				cfg.LocalCache = cache
			}
			const name = "example.com"
			res := testIssuedCertResource(t, iss, name, time.Now())
			if err := cfg.saveCertResource(ctx, iss, res); err != nil {
				t.Fatal(err)
			}
			if mode != "remote" && cache.saves != 1 {
				t.Fatal("local save bypassed resource interface")
			}
			remote.loadErr = errors.New("offline")
			got, err := cfg.loadCertResource(ctx, iss, name, cfg.cachedStorage())
			if err != nil || !bytes.Equal(got.CertificatePEM, res.CertificatePEM) || remote.loads != 0 {
				t.Fatalf("local hit: %v", err)
			}
			remote.loadErr = nil
			if mode != "local" {
				remote.saveErr = errors.New("save failed")
				if err := cfg.saveCertResource(ctx, iss, testIssuedCertResource(t, iss, name, time.Now())); err == nil {
					t.Fatal("expected failed save")
				}
				got, err = cfg.loadCertResource(ctx, iss, name, cfg.cachedStorage())
				if err != nil || !bytes.Equal(got.CertificatePEM, res.CertificatePEM) {
					t.Fatalf("failed save reached cache: %v", err)
				}
				remote.saveErr = nil
			}
			cache.loadErr = errors.New("local load failed")
			cache.saveErr = errors.New("local write failed")
			next := testIssuedCertResource(t, iss, name, time.Now())
			if err := cfg.saveCertResource(ctx, iss, next); err != nil {
				t.Fatal(err)
			}
			got, err = cfg.loadCertResource(ctx, iss, name, cfg.cachedStorage())
			if err != nil || !bytes.Equal(got.CertificatePEM, next.CertificatePEM) {
				t.Fatalf("refresh: %v", err)
			}
			if err := cfg.deleteSiteAssets(ctx, iss.IssuerKey(), name, next.CertificatePEM); err != nil {
				t.Fatal(err)
			}
			if cfg.LocalCache.Exists(ctx, StorageKeys.SiteCert(iss.IssuerKey(), name)) {
				t.Fatal("local copy survived deletion")
			}
		})
	}
}

func TestCertificateStorageMaintenance(t *testing.T) {
	ctx := t.Context()
	cfg, iss, _, _ := testLocalCacheConfig(t)
	s := newResourceBackend(t)
	cfg.Storage = s
	cfg.OCSP.DisableStapling = true
	const name = "example.com"
	expired := testIssuedCertResource(t, iss, name, time.Now().Add(-100*24*time.Hour))
	if err := cfg.saveCertResource(ctx, iss, expired); err != nil {
		t.Fatal(err)
	}
	old, err := cfg.loadManagedCertificate(ctx, name, cfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}
	if err := deleteExpiredCerts(ctx, s, cfg.Logger, 0); err != nil {
		t.Fatal(err)
	}
	if s.deletes != 1 {
		t.Fatalf("cleanup issued %d deletes", s.deletes)
	}
	next := testIssuedCertResource(t, iss, name, time.Now())
	if err := cfg.saveCertResource(ctx, iss, next); err != nil {
		t.Fatal(err)
	}
	if stored, err := cfg.storeARI(ctx, old, acme.RenewalInfo{}); err != nil || stored {
		t.Fatalf("stale ARI: %v, %v", stored, err)
	}
	if err := cfg.deleteSiteAssets(ctx, iss.IssuerKey(), name, expired.CertificatePEM); err != nil {
		t.Fatal(err)
	}
	current, err := cfg.loadManagedCertificate(ctx, name, cfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}
	ari := acme.RenewalInfo{ExplanationURL: "https://example.com/renew"}
	if stored, err := cfg.storeARI(ctx, current, ari); err != nil || !stored {
		t.Fatalf("ARI: %v, %v", stored, err)
	}
	updated, err := cfg.loadCertResource(ctx, iss, name, cfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}
	info, err := updated.getARI()
	if err != nil || info == nil || info.ExplanationURL != ari.ExplanationURL || !bytes.Equal(updated.PrivateKeyPEM, next.PrivateKeyPEM) {
		t.Fatalf("ARI lost or key replaced: %v", err)
	}
	if err := cfg.moveCompromisedPrivateKey(ctx, current, cfg.Logger); err != nil {
		t.Fatal(err)
	}
	archived, err := s.Load(ctx, StorageKeys.SitePrivateKey(iss.IssuerKey(), name)+".compromised")
	if err != nil || !bytes.Equal(archived, next.PrivateKeyPEM) {
		t.Fatalf("archive: %v", err)
	}
	if key, _, _, err := cfg.reusePrivateKey(ctx, name); err != nil || key != nil {
		t.Fatalf("compromised key still available: %v", err)
	}
}

func TestCertificateStorageSnapshots(t *testing.T) {
	ctx := t.Context()
	cfg, primary, other, _ := testTwoIssuerConfig(t)
	cfg.Storage = newResourceBackend(t)
	const name = "example.com"
	a := testIssuedCertResource(t, primary, name, time.Now())
	b := testIssuedCertResource(t, primary, name, time.Now().Add(-time.Hour))
	b.IssuerData = mustJSON(acme.Certificate{URL: "https://example.com/b"})
	for iss, cert := range map[Issuer]CertificateResource{primary: a, other: b} {
		if err := cfg.saveCertResource(ctx, iss, cert); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		for range 4 {
			for _, cert := range []CertificateResource{b, a} {
				if err := cfg.saveCertResource(ctx, primary, cert); err != nil {
					done <- err
					return
				}
			}
		}
		done <- nil
	}()
	for range 32 {
		res, err := cfg.loadCertResource(ctx, primary, name, cfg.groundTruthStorage())
		if err != nil {
			t.Error(err)
			break
		}
		want := a
		if bytes.Equal(res.CertificatePEM, b.CertificatePEM) {
			want = b
		}
		if !bytes.Equal(res.PrivateKeyPEM, want.PrivateKeyPEM) || !bytes.Equal(res.IssuerData, want.IssuerData) || !bytes.Equal(res.CertificatePEM, want.CertificatePEM) {
			t.Error("mixed certificate versions")
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	res, err := cfg.loadCertResource(ctx, other, name, cfg.groundTruthStorage())
	if err != nil || !bytes.Equal(res.PrivateKeyPEM, b.PrivateKeyPEM) {
		t.Fatalf("other issuer affected: %v", err)
	}
}

func TestCertificateStorageCleanupRechecks(t *testing.T) {
	ctx := t.Context()
	cfg, iss, _, _ := testLocalCacheConfig(t)
	s := newResourceBackend(t)
	cfg.Storage = s
	const name = "example.com"
	expired := testIssuedCertResource(t, iss, name, time.Now().Add(-100*24*time.Hour))
	if err := cfg.saveCertResource(ctx, iss, expired); err != nil {
		t.Fatal(err)
	}
	next := testIssuedCertResource(t, iss, name, time.Now())
	// A renewal commits after cleanup's initial scan but before its folder lock.
	replaced := false
	s.beforeFolderLock = func() {
		replaced = true
		if err := s.StoreCertificateResource(ctx, StorageKeys.CertsSitePrefix(iss.IssuerKey(), name), next); err != nil {
			t.Fatal(err)
		}
	}
	if err := deleteExpiredCerts(ctx, s, cfg.Logger, 0); err != nil {
		t.Fatal(err)
	}
	if !replaced || s.deletes != 0 {
		t.Fatal("cleanup failed to preserve a concurrent renewal")
	}
}

// A certificate that can't be deleted must not keep others from being cleaned up.
func TestCertificateStorageCleanupContinues(t *testing.T) {
	ctx := t.Context()
	cfg, iss, _, _ := testLocalCacheConfig(t)
	s := newResourceBackend(t)
	cfg.Storage = s
	for _, name := range []string{"a.example", "b.example"} {
		if err := cfg.saveCertResource(ctx, iss, testIssuedCertResource(t, iss, name, time.Now().Add(-100*24*time.Hour))); err != nil {
			t.Fatal(err)
		}
	}
	s.deleteErr = errors.New("backend unavailable")
	if err := deleteExpiredCerts(ctx, s, cfg.Logger, 0); err != nil {
		t.Fatal(err)
	}
	if s.deletes != 2 {
		t.Fatalf("cleanup tried to delete %d certificates, expected 2", s.deletes)
	}
}

// Storage that doesn't implement CertificateStorage keeps using single assets.
func TestOrdinaryStorageMaintenance(t *testing.T) {
	ctx := t.Context()
	cfg, iss, _, _ := testLocalCacheConfig(t)
	cfg.OCSP.DisableStapling = true
	const name = "example.com"
	folder := StorageKeys.CertsSitePrefix(iss.IssuerKey(), name)
	save := func() CertificateResource {
		t.Helper()
		res := testIssuedCertResource(t, iss, name, time.Now())
		if err := cfg.saveCertResource(ctx, iss, res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	load := func() Certificate {
		t.Helper()
		cert, err := cfg.loadManagedCertificate(ctx, name, cfg.groundTruthStorage())
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	save()
	stale := load()
	res := save()
	current := load()
	ari := acme.RenewalInfo{ExplanationURL: "https://example.com/renew"}
	if stored, err := cfg.storeARI(ctx, stale, ari); err != nil || stored {
		t.Fatalf("ARI of replaced certificate: stored=%v, %v", stored, err)
	}
	if stored, err := cfg.storeARI(ctx, current, ari); err != nil || !stored {
		t.Fatalf("ARI: stored=%v, %v", stored, err)
	}
	updated, err := cfg.loadCertResource(ctx, iss, name, cfg.groundTruthStorage())
	if err != nil {
		t.Fatal(err)
	}
	if info, err := updated.getARI(); err != nil || info == nil || info.ExplanationURL != ari.ExplanationURL {
		t.Fatalf("ARI was not stored: %v", err)
	}
	if !bytes.Equal(updated.CertificatePEM, res.CertificatePEM) || !bytes.Equal(updated.PrivateKeyPEM, res.PrivateKeyPEM) {
		t.Fatal("storing ARI changed the certificate or key")
	}

	priv := StorageKeys.SitePrivateKey(iss.IssuerKey(), name)
	if err := cfg.moveCompromisedPrivateKey(ctx, stale, cfg.Logger); err != nil {
		t.Fatal(err)
	}
	if !cfg.Storage.Exists(ctx, priv) {
		t.Fatal("moved a key that was already replaced")
	}
	if err := cfg.moveCompromisedPrivateKey(ctx, current, cfg.Logger); err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.Exists(ctx, priv) {
		t.Fatal("compromised key is still in use")
	}
	if archived, err := cfg.Storage.Load(ctx, priv+".compromised"); err != nil || !bytes.Equal(archived, res.PrivateKeyPEM) {
		t.Fatalf("archived key: %v", err)
	}

	// revocation removes the folder, unless it has other assets like that key
	res = save()
	if err := cfg.deleteSiteAssets(ctx, iss.IssuerKey(), name, res.CertificatePEM); err != nil {
		t.Fatal(err)
	}
	if !cfg.Storage.Exists(ctx, priv+".compromised") {
		t.Fatal("archived key was deleted")
	}
	if err := cfg.Storage.Delete(ctx, priv+".compromised"); err != nil {
		t.Fatal(err)
	}
	res = save()
	if err := cfg.deleteSiteAssets(ctx, iss.IssuerKey(), name, res.CertificatePEM); err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.Exists(ctx, folder) {
		t.Fatal("empty site folder was left behind")
	}
}

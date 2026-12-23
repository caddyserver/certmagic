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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestOnDemandDecideAfterStorageLoad(t *testing.T) {
	const name = "site.example.com"
	denied := errors.New("permission unavailable")
	for _, tc := range []struct {
		label, stored                   string
		first, allow, expired, wantCert bool
		calls                           int
	}{
		{label: "default denies before storage", stored: name, calls: 1},
		{label: "default allows before storage", stored: name, allow: true, wantCert: true, calls: 1},
		{label: "exact", first: true, stored: name, wantCert: true},
		{label: "wildcard", first: true, stored: "*.example.com", wantCert: true},
		{label: "miss", first: true, calls: 1},
		{label: "renewal denied", first: true, stored: name, expired: true, calls: 1},
	} {
		t.Run(tc.label, func(t *testing.T) {
			cfg, issuer, storage, _ := testLocalCacheConfig(t)
			cfg.DisableARI = true
			if tc.stored != "" {
				start := time.Now().Add(-time.Hour)
				if tc.expired {
					start = start.Add(-91 * 24 * time.Hour)
				}
				saveTestCertResource(t, cfg, issuer, tc.stored, start)
			}
			storage.calls = nil
			calls := 0
			var policy DecisionPolicy
			if tc.first {
				policy = DecideAfterStorageLoad
			}
			cfg.OnDemand = &OnDemandConfig{DecisionPolicy: policy, DecisionFunc: func(_ context.Context, s string) error {
				calls++
				if s != name || readAssetsOf(storage, issuer, name) != tc.first {
					t.Errorf("unexpected decision for %q after storage calls %v", s, storage.calls)
				}
				if tc.allow {
					return nil
				}
				return denied
			}}
			cert, err := cfg.getCertDuringHandshake(t.Context(), &tls.ClientHelloInfo{ServerName: name}, true)
			if tc.wantCert {
				if err != nil || cert.Empty() || cert.Leaf.VerifyHostname(name) != nil {
					t.Fatalf("expected matching certificate, got %v", err)
				}
			} else if !errors.Is(err, denied) || !cert.Empty() {
				t.Fatalf("expected permission failure, got %v", err)
			}
			if calls != tc.calls || readAssetsOf(storage, issuer, name) != (tc.first || tc.allow) {
				t.Errorf("decision calls=%d, storage calls=%v", calls, storage.calls)
			}
		})
	}
}

func TestOnDemandDecideAfterStorageLoadRestrictions(t *testing.T) {
	cfg, _, storage, _ := testLocalCacheConfig(t)
	cfg.OnDemand = &OnDemandConfig{DecisionPolicy: DecideAfterStorageLoad, hostAllowlist: map[string]struct{}{"allowed.example.com": {}}}
	for _, name := range []string{"denied.example.com", ".example.com"} {
		if _, err := cfg.getCertDuringHandshake(t.Context(), &tls.ClientHelloInfo{ServerName: name}, true); err == nil || len(storage.calls) != 0 {
			t.Fatalf("%s: err=%v storage calls=%v", name, err, storage.calls)
		}
	}
}

func TestOnDemandDecideAfterStorageLoadMissingAssets(t *testing.T) {
	cfg, issuer, _, _ := testLocalCacheConfig(t)
	cfg.DisableARI = true
	const name = "expired.example.com"
	res := testIssuedCertResource(t, issuer, name, time.Now().Add(-91*24*time.Hour))
	cert, err := makeCertificate(res.CertificatePEM, res.PrivateKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	denied := errors.New("denied")
	for _, policy := range []DecisionPolicy{"", DecideBeforeStorageLoad, DecideAfterStorageLoad} {
		cfg.OnDemand = &OnDemandConfig{DecisionPolicy: policy, DecisionFunc: func(context.Context, string) error { return denied }}
		if _, err := cfg.handshakeMaintenance(t.Context(), &tls.ClientHelloInfo{ServerName: name, Conn: testConn{}}, cert); !errors.Is(err, denied) {
			t.Fatalf("policy %q: expected refusal to replace missing assets, got %v", policy, err)
		}
	}
}

// If renewal is denied, a usable certificate should stay in the cache instead
// of being loaded again with every handshake, but a revoked one must not be served.
func TestOnDemandDecideAfterStorageLoadRenewalDenied(t *testing.T) {
	const name = "due.example.com"
	denied := errors.New("denied")
	hello := &tls.ClientHelloInfo{ServerName: name, Conn: testConn{}}

	t.Run("due for renewal", func(t *testing.T) {
		cfg, issuer, storage, _ := testLocalCacheConfig(t)
		synctest.Test(t, func(t *testing.T) {
			// let FileStorage lock refreshers exit before leaving virtual time
			defer time.Sleep(2 * lockFreshnessInterval)
			cfg.DisableARI = true
			saveTestCertResource(t, cfg, issuer, name, time.Now().Add(-80*24*time.Hour))
			calls := 0
			cfg.OnDemand = &OnDemandConfig{DecisionPolicy: DecideAfterStorageLoad, DecisionFunc: func(context.Context, string) error {
				calls++
				return denied
			}}
			for i := range 3 {
				storage.calls = nil
				cert, err := cfg.getCertDuringHandshake(t.Context(), hello, true)
				if err != nil || cert.Empty() {
					t.Fatalf("handshake %d: expected stored certificate, got %v", i, err)
				}
				synctest.Wait()
				if calls != i+1 {
					t.Errorf("handshake %d: permission was asked %d times", i, calls)
				}
				if loaded := readAssetsOf(storage, issuer, name); loaded != (i == 0) {
					t.Errorf("handshake %d: loaded from storage = %v", i, loaded)
				}
			}
		})
	})

	t.Run("revoked", func(t *testing.T) {
		cfg, issuer, _, _ := testLocalCacheConfig(t)
		cfg.DisableARI = true
		cfg.OnDemand = &OnDemandConfig{DecisionPolicy: DecideAfterStorageLoad, DecisionFunc: func(context.Context, string) error { return denied }}
		saveRevokedCertResource(t, cfg, issuer, name)
		for i := range 2 {
			cert, err := cfg.getCertDuringHandshake(t.Context(), hello, true)
			if !errors.Is(err, denied) || !cert.Empty() {
				t.Fatalf("handshake %d: expected revoked certificate to be refused, got %v", i, err)
			}
			// same if another handshake was expected to have replaced it
			if cert, err := cfg.getCertAfterWaiting(t.Context(), defaultTestLogger, hello); !errors.Is(err, denied) || !cert.Empty() {
				t.Fatalf("handshake %d: got revoked certificate after waiting (error: %v)", i, err)
			}
			if n := len(cfg.certCache.AllMatchingCertificates(name)); n != 0 {
				t.Fatalf("handshake %d: %d revoked certificates left in the cache", i, n)
			}
		}
	})
}

// saveRevokedCertResource stores a certificate
// whose OCSP responder reports it as revoked.
func saveRevokedCertResource(t *testing.T, cfg *Config, issuer Issuer, name string) {
	t.Helper()
	now := time.Now()
	ca, caKey, caPEM := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	var response []byte
	responder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(response) }))
	t.Cleanup(responder.Close)
	leaf, key, leafPEM := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), OCSPServer: []string{responder.URL},
	}, ca, caKey)
	var err error
	response, err = ocsp.CreateResponse(ca, ca, ocsp.Response{
		Status: ocsp.Revoked, SerialNumber: leaf.SerialNumber,
		ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Hour), RevokedAt: now.Add(-time.Minute),
	}, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.saveCertResource(t.Context(), issuer, CertificateResource{
		SANs: []string{name}, CertificatePEM: append(leafPEM, caPEM...), PrivateKeyPEM: keyPEM,
	}); err != nil {
		t.Fatal(err)
	}
}

type gatedLoadStorage struct {
	Storage
	gate  chan struct{}
	reads atomic.Int32
}

func (s *gatedLoadStorage) Load(ctx context.Context, key string) ([]byte, error) {
	s.reads.Add(1)
	<-s.gate
	return s.Storage.Load(ctx, key)
}

func TestOnDemandDecideAfterStorageLoadConcurrent(t *testing.T) {
	const name = "concurrent.example.com"
	cfg, _, storage, _ := testLocalCacheConfig(t)
	cfg.DisableARI = true
	miss := errors.New("denied after storage miss")
	denied := errors.New("denied")
	deny := func(context.Context, string) error { return denied }
	cfg.OnDemand = &OnDemandConfig{DecisionPolicy: DecideAfterStorageLoad, DecisionFunc: func(context.Context, string) error { return miss }}
	other, _, _, _ := testLocalCacheConfig(t)
	other.OnDemand = &OnDemandConfig{DecisionFunc: deny}

	synctest.Test(t, func(t *testing.T) {
		gated := &gatedLoadStorage{Storage: storage.Storage, gate: make(chan struct{})}
		cfg.Storage = gated
		for range 5 {
			go func() {
				_, err := cfg.getCertDuringHandshake(t.Context(), &tls.ClientHelloInfo{ServerName: name}, true)
				if !errors.Is(err, miss) {
					t.Errorf("expected shared storage miss, got %v", err)
				}
			}()
		}
		synctest.Wait()
		if n := gated.reads.Load(); n != 1 {
			t.Errorf("expected one in-flight storage read, got %d", n)
		}
		// A different policy must still ask before loading this name.
		if _, err := other.getCertDuringHandshake(t.Context(), &tls.ClientHelloInfo{ServerName: name}, true); !errors.Is(err, denied) {
			t.Errorf("expected independent denial, got %v", err)
		}
		close(gated.gate)
		synctest.Wait()
	})
}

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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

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
				RenewAt:    func(*x509.Certificate) time.Time { return tc.at },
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
				cfg.RenewAt = func(leaf *x509.Certificate) time.Time {
					if key, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && key.Curve == elliptic.P256() {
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
	issuer := &fakeIssuer{key: "peer"}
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
	cfg.RenewAt = func(leaf *x509.Certificate) time.Time {
		if leaf.Equal(old.Leaf) {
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
	if len(certs) != 1 || certs[0].Leaf.Equal(old.Leaf) || issuer.issued {
		t.Fatal("expected to reload the peer's replacement without issuing")
	}
}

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
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"
)

type csrTestIssuer struct {
	id       string
	requests []*x509.CertificateRequest
	fail     bool
}

func (iss *csrTestIssuer) IssuerKey() string { return iss.id }

func (iss *csrTestIssuer) Issue(_ context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	iss.requests = append(iss.requests, csr)
	if iss.fail {
		return nil, errors.New("issuer unavailable")
	}
	ca, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{
		SerialNumber:   big.NewInt(int64(len(iss.requests))),
		Subject:        csr.Subject,
		DNSNames:       csr.DNSNames,
		EmailAddresses: csr.EmailAddresses,
		NotBefore:      time.Now().Add(-time.Hour),
		NotAfter:       time.Now().Add(24 * time.Hour),
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	// ZeroSSL puts the requested CommonName in the issued certificate's SANs.
	if iss.id == zerosslIssuerKey && csr.Subject.CommonName != "" {
		leaf.DNSNames = []string{csr.Subject.CommonName}
	}
	parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Test CA"}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, parent, csr.PublicKey, ca)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

type customCSRIssuer struct {
	*csrTestIssuer
	customize   func(*x509.CertificateRequest) error
	precheckErr error
	customized  int
}

func (iss *customCSRIssuer) PreCheck(context.Context, []string, bool) error { return iss.precheckErr }
func (iss *customCSRIssuer) CustomizeCSR(_ context.Context, csr *x509.CertificateRequest) error {
	iss.customized++
	return iss.customize(csr)
}

func TestCSRCustomizer(t *testing.T) {
	const name = "client@example.com"
	ext := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}, Critical: true}
	issuer := &customCSRIssuer{
		csrTestIssuer: &csrTestIssuer{id: "custom"},
		customize: func(csr *x509.CertificateRequest) error {
			if !slices.Equal(csr.EmailAddresses, []string{name}) {
				t.Errorf("request to customize has SANs %v, want %s", csr.EmailAddresses, name)
			}
			csr.Subject = pkix.Name{CommonName: "Backend Client", OrganizationalUnit: []string{"Operations"}}
			csr.ExtraExtensions = append(csr.ExtraExtensions, ext)
			return nil
		},
	}
	base, _, _, _ := testLocalCacheConfig(t)
	cfg := newWithCache(base.certCache, Config{Storage: base.Storage, Issuers: []Issuer{issuer}, MustStaple: true, Logger: defaultTestLogger})
	cfg.OCSP.DisableStapling = true
	var eventCSR []byte
	cfg.OnEvent = func(_ context.Context, event string, data map[string]any) error {
		if event == "cert_obtained" {
			block, _ := pem.Decode(data["csr_pem"].([]byte))
			if block == nil {
				t.Fatal("missing request in event")
			}
			eventCSR = block.Bytes
		}
		return nil
	}
	ctx := t.Context()
	for i := range 2 {
		var err error
		if i == 0 {
			err = cfg.ObtainCertSync(ctx, name)
		} else {
			err = cfg.RenewCertSync(ctx, name, true)
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(issuer.requests) != i+1 || issuer.customized != i+1 {
			t.Fatalf("customized %d and issued %d times, want %d", issuer.customized, len(issuer.requests), i+1)
		}
		req := issuer.requests[i]
		if !bytes.Equal(eventCSR, req.Raw) {
			t.Fatal("cert_obtained did not include the signed request used by the issuer")
		}
		if !slices.Equal(req.EmailAddresses, []string{name}) || req.Subject.CommonName != "Backend Client" ||
			!slices.Equal(req.Subject.OrganizationalUnit, []string{"Operations"}) {
			t.Fatalf("unexpected CSR subject %v or SANs %v", req.Subject, req.EmailAddresses)
		}
		for _, want := range []pkix.Extension{ext, mustStapleExtension} {
			if !slices.ContainsFunc(req.Extensions, func(got pkix.Extension) bool {
				return got.Id.Equal(want.Id) && got.Critical == want.Critical && bytes.Equal(got.Value, want.Value)
			}) {
				t.Errorf("missing extension %s", want.Id)
			}
		}
		saved, err := cfg.loadCertResource(ctx, issuer, name, cfg.Storage)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(saved.SANs, []string{name}) || saved.NamesKey() != name {
			t.Fatalf("stored identifiers: %v", saved.SANs)
		}
		cert, err := cfg.CacheManagedCertificate(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if cert.Leaf.Subject.CommonName != "Backend Client" || cert.Leaf.SerialNumber.Int64() != int64(i+1) || !slices.Equal(cert.Leaf.EmailAddresses, []string{name}) {
			t.Fatal("wrong certificate after reload")
		}
	}
}

func TestCSRCustomizerFallback(t *testing.T) {
	const name = "example.com"
	failed := errors.New("failed")
	for _, tc := range []struct {
		name                      string
		precheckErr, customizeErr error
		wantCustom, wantIssue     int
	}{
		{name: "precheck", precheckErr: failed},
		{name: "customize", customizeErr: failed, wantCustom: 1},
		{name: "issue", wantCustom: 1, wantIssue: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := &customCSRIssuer{
				csrTestIssuer: &csrTestIssuer{id: "bad", fail: true},
				customize: func(csr *x509.CertificateRequest) error {
					csr.Subject.CommonName = "Private issuer"
					csr.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}}
					return tc.customizeErr
				},
				precheckErr: tc.precheckErr,
			}
			good := &csrTestIssuer{id: "good"}
			cfg := newWithCache(new(Cache), Config{Storage: &FileStorage{Path: t.TempDir()}, Issuers: []Issuer{bad, good}, Logger: defaultTestLogger})
			if err := cfg.ObtainCertSync(t.Context(), name); err != nil {
				t.Fatal(err)
			}
			if err := cfg.RenewCertSync(t.Context(), name, true); err != nil {
				t.Fatal(err)
			}
			if bad.customized != 2*tc.wantCustom || len(bad.requests) != 2*tc.wantIssue || len(good.requests) != 2 {
				t.Fatalf("customized %d, attempted %d, fallback %d", bad.customized, len(bad.requests), len(good.requests))
			}
			for _, req := range good.requests {
				if req.Subject.CommonName != "" || !slices.Equal(req.DNSNames, []string{name}) || len(req.Extensions) != 1 {
					t.Fatal("customization leaked to fallback")
				}
			}
		})
	}
}

// Issuers must not change what CertMagic sets, and
// the CA must not even get to see such a request.
func TestCSRCustomizerKeepsOwnSettings(t *testing.T) {
	custom := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}
	for _, tc := range []struct {
		name      string
		customize func(*x509.CertificateRequest)
	}{
		{"change name", func(csr *x509.CertificateRequest) { csr.DNSNames = []string{"other.example.com"} }},
		{"add name", func(csr *x509.CertificateRequest) { csr.DNSNames = append(csr.DNSNames, "other.example.com") }},
		{"override SAN extension", func(csr *x509.CertificateRequest) {
			csr.ExtraExtensions = append(csr.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: []byte{0x30, 0}})
		}},
		{"remove Must-Staple", func(csr *x509.CertificateRequest) { csr.ExtraExtensions = []pkix.Extension{custom} }},
		{"duplicate Must-Staple", func(csr *x509.CertificateRequest) {
			csr.ExtraExtensions = append(csr.ExtraExtensions, mustStapleExtension)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			iss := &customCSRIssuer{csrTestIssuer: &csrTestIssuer{id: "custom"}, customize: func(csr *x509.CertificateRequest) error {
				tc.customize(csr)
				return nil
			}}
			cfg := newWithCache(new(Cache), Config{Storage: &FileStorage{Path: t.TempDir()}, Issuers: []Issuer{iss}, MustStaple: true, Logger: defaultTestLogger})
			if err := cfg.ObtainCertSync(t.Context(), "example.com"); err == nil || len(iss.requests) != 0 {
				t.Errorf("expected rejection before issuance, got %d requests (error: %v)", len(iss.requests), err)
			}
		})
	}
}

func TestZeroSSLCSR(t *testing.T) {
	const name = "example.com"
	issuer := &csrTestIssuer{id: (&ZeroSSLIssuer{}).IssuerKey()}
	cfg := newWithCache(new(Cache), Config{
		Storage: &FileStorage{Path: t.TempDir()},
		Issuers: []Issuer{issuer},
		Logger:  defaultTestLogger,
	})
	if err := cfg.ObtainCertSync(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	if err := cfg.RenewCertSync(t.Context(), name, true); err != nil {
		t.Fatal(err)
	}
	if len(issuer.requests) != 2 {
		t.Fatalf("got %d requests, want issuance and renewal", len(issuer.requests))
	}
	for i, phase := range []string{"issuance", "renewal"} {
		req := issuer.requests[i]
		if req.Subject.CommonName != name {
			t.Errorf("%s: got CommonName %q, want %q", phase, req.Subject.CommonName, name)
		}
		for _, ext := range req.Extensions {
			if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
				t.Errorf("%s: unexpected SAN extension in ZeroSSL CSR", phase)
			}
		}
	}
}

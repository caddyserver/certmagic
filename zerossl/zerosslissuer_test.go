package zerossl

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
)

func TestBuildZeroSSLCSR(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const name = "example.com"
	csr, err := buildZeroSSLCSR([]string{name}, key)
	if err != nil {
		t.Fatalf("buildZeroSSLCSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("invalid CSR signature: %v", err)
	}
	if csr.Subject.CommonName != name {
		t.Errorf("CommonName = %q, want %q", csr.Subject.CommonName, name)
	}
	if len(csr.DNSNames) != 0 {
		t.Errorf("expected no duplicate SAN DNSNames for single short domain, got %v", csr.DNSNames)
	}
	for _, ext := range csr.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			t.Error("unexpected SAN extension in single-domain ZeroSSL CSR")
		}
	}
}

func TestZeroSSLHTTPChallengeHandler(t *testing.T) {
	storage := &certmagic.FileStorage{Path: t.TempDir()}
	reg := certmagic.NewChallengeRegistry()
	iss := &ZeroSSLIssuer{APIKey: "test-key"}
	env := certmagic.IssuerEnv{Storage: storage, Challenges: reg}

	const (
		host  = "example.com"
		path  = "/.well-known/pki-validation/ABC123.txt"
		token = "line1\nline2"
	)

	// 1. Distributed storage path.
	chal := acme.Challenge{
		Identifier: acme.Identifier{Value: host},
		URL:        "http://" + host + path,
		Token:      token,
	}
	if err := certmagic.StoreChallengeToken(t.Context(), storage, iss.challengeStoragePrefix(), host, chal); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	rw := httptest.NewRecorder()
	if !iss.HandleHTTPChallenge(rw, req, env) {
		t.Fatal("expected ZeroSSLIssuer.HandleHTTPChallenge to handle distributed validation")
	}
	if rw.Body.String() != token {
		t.Fatalf("body = %q, want %q", rw.Body.String(), token)
	}

	// Non-matching path must NOT be handled (allows proxied traffic through!).
	otherReq := httptest.NewRequest(http.MethodGet, "http://"+host+"/.well-known/pki-validation/OTHER.txt", nil)
	otherRW := httptest.NewRecorder()
	if iss.HandleHTTPChallenge(otherRW, otherReq, env) {
		t.Fatal("expected non-matching ZeroSSL path to fall through")
	}

	// 2. Manager.HandleHTTPChallenge dispatches automatically to ZeroSSLIssuer!
	mgr, err := certmagic.New(certmagic.Options{
		Storage:            storage,
		DisableMaintenance: true,
		Policy:             certmagic.Policy{Issuers: []certmagic.Issuer{iss}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close(t.Context())

	rw2 := httptest.NewRecorder()
	if !mgr.HandleHTTPChallenge(rw2, req) || rw2.Body.String() != token {
		t.Fatalf("Manager.HandleHTTPChallenge did not dispatch to ZeroSSLIssuer: body=%q", rw2.Body.String())
	}
}

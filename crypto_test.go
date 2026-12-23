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
//
//go:debug rsa1024min=0
package certmagic

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

func TestEncodeDecodeRSAPrivateKey(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 128)
	if err != nil {
		t.Fatal(err)
	}

	savedBytes, err := PEMEncodePrivateKey(privateKey)
	if err != nil {
		t.Fatal("error saving private key:", err)
	}

	loadedKey, err := PEMDecodePrivateKey(savedBytes)
	if err != nil {
		t.Error("error loading private key:", err)
	}

	if _, err = PEMDecodePrivateKey(savedBytes[2:]); err == nil {
		t.Error("loading private key should have failed")
	}

	if !privateKeysSame(privateKey, loadedKey) {
		t.Error("Expected key bytes to be the same, but they weren't")
	}
}

func TestSaveAndLoadECCPrivateKey(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	savedBytes, err := PEMEncodePrivateKey(privateKey)
	if err != nil {
		t.Fatal("error saving private key:", err)
	}

	loadedKey, err := PEMDecodePrivateKey(savedBytes)
	if err != nil {
		t.Error("error loading private key:", err)
	}

	if !privateKeysSame(privateKey, loadedKey) {
		t.Error("Expected key bytes to be the same, but they weren't")
	}
}

func privateKeysSame(a, b crypto.PrivateKey) bool {
	return bytes.Equal(privateKeyBytes(a), privateKeyBytes(b))
}

func privateKeyBytes(key crypto.PrivateKey) []byte {
	keyBytes, _ := x509.MarshalPKCS8PrivateKey(key)
	return keyBytes
}

func TestParseAndSupportedKeyTypes(t *testing.T) {
	supported := SupportedKeyTypes()
	if len(supported) != 11 {
		t.Fatalf("len(SupportedKeyTypes()) = %d, want 11", len(supported))
	}
	for _, kt := range supported {
		parsed, err := ParseKeyType(string(kt))
		if err != nil || parsed != kt {
			t.Errorf("ParseKeyType(%q) = (%q, %v), want (%q, nil)", kt, parsed, err, kt)
		}
	}
	for input, want := range map[string]KeyType{
		"P-384":      P384,
		"ecdsa-p521": P521,
		"ML-DSA-44":  MLDSA44,
		"ml_dsa_87":  MLDSA87,
		" RSA-2048 ": RSA2048,
	} {
		got, err := ParseKeyType(input)
		if err != nil || got != want {
			t.Errorf("ParseKeyType(%q) = (%q, %v), want (%q, nil)", input, got, err, want)
		}
	}
	if _, err := ParseKeyType("unknown"); err == nil {
		t.Error("expected error for unknown key type")
	}
}

func TestStandardKeyGeneratorAndMatches(t *testing.T) {
	types := []KeyType{"", P256, P384, P521, ED25519, RSA2048, RSA3072}
	keys := make(map[KeyType]crypto.PrivateKey, len(types))
	for _, kt := range types {
		priv, err := (StandardKeyGenerator{KeyType: kt}).GenerateKey()
		if err != nil {
			t.Fatalf("GenerateKey(%q): %v", kt, err)
		}
		keys[kt] = priv

		encoded, err := PEMEncodePrivateKey(priv)
		if err != nil {
			t.Fatalf("PEMEncodePrivateKey(%q): %v", kt, err)
		}
		decoded, err := PEMDecodePrivateKey(encoded)
		if err != nil {
			t.Fatalf("PEMDecodePrivateKey(%q): %v", kt, err)
		}
		if !privateKeysSame(priv, decoded) {
			t.Fatalf("round-tripped key mismatch for %q", kt)
		}
		if !keyMatchesSource(priv, StandardKeyGenerator{KeyType: kt}) {
			t.Errorf("keyMatchesSource(%q, %q) = false, want true", kt, kt)
		}
		if !keyMatchesSource(priv, &StandardKeyGenerator{KeyType: kt}) {
			t.Errorf("keyMatchesSource(%q, *%q) = false, want true", kt, kt)
		}
		if !keyMatchesSource(priv, nil) {
			t.Errorf("keyMatchesSource(%q, nil) = false, want true", kt)
		}
	}

	if !keyMatchesSource(keys[""], StandardKeyGenerator{KeyType: P384}) {
		t.Error("default key should match P384")
	}
	if !keyMatchesSource(keys[P384], StandardKeyGenerator{KeyType: ""}) {
		t.Error("P384 key should match default KeyType")
	}
	if keyMatchesSource(keys[P256], StandardKeyGenerator{KeyType: P384}) {
		t.Error("P256 key should not match P384")
	}
	if keyMatchesSource(keys[P384], StandardKeyGenerator{KeyType: P521}) {
		t.Error("P384 key should not match P521")
	}
	if keyMatchesSource(keys[RSA2048], StandardKeyGenerator{KeyType: RSA3072}) {
		t.Error("RSA2048 key should not match RSA3072")
	}
	if keyMatchesSource(keys[ED25519], StandardKeyGenerator{KeyType: P384}) {
		t.Error("ED25519 key should not match P384")
	}
}

func testTwoIssuerManager(t *testing.T, loadFirstUsable bool) (*Manager, *Policy, *ACMEIssuer, *ACMEIssuer, *recordingStorage) {
	t.Helper()

	preferred := &ACMEIssuer{CA: "https://preferred.example.com/acme/directory"}
	fallback := &ACMEIssuer{CA: "https://fallback.example.com/acme/directory"}
	storage := &recordingStorage{Storage: &FileStorage{Path: t.TempDir()}}
	policy := Policy{
		Issuers:             []Issuer{preferred, fallback},
		LoadFirstUsableCert: loadFirstUsable,
		RenewalWindowRatio:  DefaultRenewalWindowRatio,
	}
	mgr := newTestManager(t, Options{
		Storage: storage,
		Policy:  policy,
	})
	return mgr, &policy, preferred, fallback, storage
}

func saveTestCertResource(t *testing.T, mgr *Manager, p *Policy, issuer Issuer, domain string, notBefore time.Time) {
	t.Helper()
	err := mgr.saveCertResource(context.Background(), p, issuer.IssuerKey(), testIssuedCertResource(t, issuer, domain, notBefore))
	if err != nil {
		t.Fatalf("saving cert resource: %v", err)
	}
}

func readAssetsOf(storage *recordingStorage, issuer Issuer, domain string) bool {
	prefix := StorageKeys.CertsSitePrefix(issuer.IssuerKey(), domain)
	for _, call := range storage.calls {
		if call.name != "Load" || len(call.args) == 0 {
			continue
		}
		if key, ok := call.args[0].(string); ok && strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

func TestLoadCertResourceAnyIssuerPrefersNewestByDefault(t *testing.T) {
	mgr, p, preferred, fallback, storage := testTwoIssuerManager(t, false)
	const domain = "example.com"
	now := time.Now()

	saveTestCertResource(t, mgr, p, preferred, domain, now.Add(-24*time.Hour))
	saveTestCertResource(t, mgr, p, fallback, domain, now)

	storage.calls = nil
	spec := mgr.specsForPolicy(t.Context(), p)[0]
	certRes, err := mgr.loadCertResourceAnyIssuer(context.Background(), p, spec, domain, storage)
	if err != nil {
		t.Fatalf("loadCertResourceAnyIssuer: %v", err)
	}
	if certRes.issuerKey != fallback.IssuerKey() {
		t.Errorf("got issuer %s, want %s", certRes.issuerKey, fallback.IssuerKey())
	}
	if !readAssetsOf(storage, fallback, domain) {
		t.Error("expected all issuers to be read when LoadFirstUsableCert is not set")
	}
}

func TestLoadFirstUsableCertSkipsLaterIssuers(t *testing.T) {
	mgr, p, preferred, fallback, storage := testTwoIssuerManager(t, true)
	const domain = "example.com"
	now := time.Now()

	saveTestCertResource(t, mgr, p, preferred, domain, now.Add(-24*time.Hour))
	saveTestCertResource(t, mgr, p, fallback, domain, now)

	storage.calls = nil
	spec := mgr.specsForPolicy(t.Context(), p)[0]
	certRes, err := mgr.loadCertResourceAnyIssuer(context.Background(), p, spec, domain, storage)
	if err != nil {
		t.Fatalf("loadCertResourceAnyIssuer: %v", err)
	}
	if certRes.issuerKey != preferred.IssuerKey() {
		t.Errorf("got issuer %s, want %s", certRes.issuerKey, preferred.IssuerKey())
	}
	if readAssetsOf(storage, fallback, domain) {
		t.Error("expected fallback issuer assets not to be read")
	}
}

func TestLoadFirstUsableCertLooksPastCertNeedingRenewal(t *testing.T) {
	mgr, p, preferred, fallback, storage := testTwoIssuerManager(t, true)
	const domain = "example.com"
	now := time.Now()

	saveTestCertResource(t, mgr, p, preferred, domain, now.Add(-85*24*time.Hour))
	saveTestCertResource(t, mgr, p, fallback, domain, now)

	storage.calls = nil
	spec := mgr.specsForPolicy(t.Context(), p)[0]
	certRes, err := mgr.loadCertResourceAnyIssuer(context.Background(), p, spec, domain, storage)
	if err != nil {
		t.Fatalf("loadCertResourceAnyIssuer: %v", err)
	}
	if certRes.issuerKey != fallback.IssuerKey() {
		t.Errorf("got issuer %s, want %s", certRes.issuerKey, fallback.IssuerKey())
	}
}

func TestLoadFirstUsableCertFindsFailoverCert(t *testing.T) {
	mgr, p, _, fallback, storage := testTwoIssuerManager(t, true)
	const domain = "example.com"

	saveTestCertResource(t, mgr, p, fallback, domain, time.Now())

	spec := mgr.specsForPolicy(t.Context(), p)[0]
	certRes, err := mgr.loadCertResourceAnyIssuer(context.Background(), p, spec, domain, storage)
	if err != nil {
		t.Fatalf("loadCertResourceAnyIssuer: %v", err)
	}
	if certRes.issuerKey != fallback.IssuerKey() {
		t.Errorf("got issuer %s, want %s", certRes.issuerKey, fallback.IssuerKey())
	}
}

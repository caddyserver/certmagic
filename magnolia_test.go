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

//go:build go1.27

package certmagic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// TestMagnoliaACME exercises Magnolia's experimental Insecure issuer.
// It skips domain validation and its certificates are untrusted.
// https://groups.google.com/a/chromium.org/g/mtcs/c/7Xz6gkc2KJs/m/1-ByDszZEAAJ
//
// CERTMAGIC_TEST_MAGNOLIA=directory go test -count=1 -run '^TestMagnoliaACME$'
// CERTMAGIC_TEST_MAGNOLIA=issue go test -count=1 -run '^TestMagnoliaACME$'
// CERTMAGIC_TEST_MAGNOLIA=issue-mldsa44 go test -count=1 -run '^TestMagnoliaACME$'
//
// Issuance requires Go 1.27+ to parse the RELATIVE-OID in the issuer
// name (golang/go#75260). It registers a disposable account.
// No mode modifies the system trust store or default issuers.
func TestMagnoliaACME(t *testing.T) {
	mode := os.Getenv("CERTMAGIC_TEST_MAGNOLIA")
	if testing.Short() {
		t.Skip("skipping live Magnolia test in short mode")
	}
	kg := DefaultKeyGenerator
	switch mode {
	case "directory", "issue":
	case "issue-mldsa44":
		kg = StandardKeyGenerator{KeyType: MLDSA44}
	default:
		t.Skip("set CERTMAGIC_TEST_MAGNOLIA to directory, issue or issue-mldsa44 for the live Magnolia test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	issuer := magnoliaIssuer(t)
	client, err := issuer.newBasicACMEClient()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := client.GetDirectory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if dir.NewAccount == "" || dir.NewOrder == "" || dir.NewNonce == "" {
		t.Fatalf("incomplete ACME directory: %+v", dir)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, dir.NewNonce, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.HTTPClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Replay-Nonce") == "" {
		t.Fatalf("newNonce: %s, expected HTTP 200 with Replay-Nonce", resp.Status)
	}
	t.Logf("directory and nonce OK, ARI endpoint %q", dir.RenewalInfo)
	if mode == "directory" {
		return
	}

	issueMagnolia(t, ctx, issuer, kg)
}

func magnoliaIssuer(t *testing.T) *ACMEIssuer {
	t.Helper()
	cfg := &Config{Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger}
	return NewACMEIssuer(cfg, ACMEIssuer{
		CA:          "https://acme.insecure.exp.magnolia-ca.dev/directory",
		DNS01Solver: magnoliaSolver{},
	})
}

const magnoliaName = "certmagic.example.com"

func issueMagnolia(t *testing.T, ctx context.Context, issuer *ACMEIssuer, kg KeyGenerator) (acme.Certificate, []byte) {
	t.Helper()
	key, err := kg.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := issuer.config.generateCSR(key, []string{magnoliaName}, false)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := issuer.Issue(ctx, csr)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	checkMagnoliaCertificate(t, ctx, issued.Certificate, keyPEM)
	return issued.Metadata.(acme.Certificate), keyPEM
}

func checkMagnoliaCertificate(t *testing.T, ctx context.Context, chain, keyPEM []byte) {
	t.Helper()
	loaded, err := makeCertificate(chain, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	// draft-ietf-plants-merkle-tree-certs-09, id-alg-mtcProof.
	var alg pkix.AlgorithmIdentifier
	mtcProof := asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}
	rest, err := asn1.Unmarshal(loaded.Leaf.RawSignatureAlgorithm, &alg)
	if err != nil || len(rest) != 0 || !alg.Algorithm.Equal(mtcProof) {
		t.Fatalf("expected an MTC proof, got signature algorithm %x", loaded.Leaf.RawSignatureAlgorithm)
	}
	t.Logf("issued %s certificate from %s", loaded.Leaf.PublicKeyAlgorithm, loaded.Leaf.Issuer)
	testMagnoliaHandshake(t, ctx, loaded, magnoliaName)
}

// Pin just the issued leaf in a private pool. This checks TLS 1.3
// presentation and proof of key possession, not MTC trust or negotiation.
func testMagnoliaHandshake(t *testing.T, ctx context.Context, loaded Certificate, name string) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(loaded.Leaf)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{loaded.Certificate}})
	client := tls.Client(b, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS13})
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The experimental service approves challenges without DNS updates.
// Supply only a DNS solver so the test never starts a public listener.
type magnoliaSolver struct{}

func (magnoliaSolver) Present(context.Context, acme.Challenge) error { return nil }
func (magnoliaSolver) CleanUp(context.Context, acme.Challenge) error { return nil }

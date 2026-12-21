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
	"encoding/pem"
	"net"
	"os"
	"testing"
	"time"
)

// The fixtures use Magnolia's experimental certificate responses with a
// random test-only ML-DSA-44 public key substituted in both leaves. This
// invalidates the Merkle proofs. Never use key.pem outside these tests.
func TestMagnoliaCertificates(t *testing.T) {
	for _, name := range []string{"standalone", "landmark"} {
		t.Run(name, func(t *testing.T) {
			properties, chain := pem.Decode(magnoliaFixture(t, name))
			if properties == nil || properties.Type != "CERTIFICATE PROPERTIES" {
				t.Fatal("missing certificate properties")
			}
			checkMagnoliaCertificate(t, t.Context(), chain, magnoliaFixture(t, "key"))
		})
	}
}

func magnoliaFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/magnolia/" + name + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const magnoliaName = "certmagic.example.com"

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
	client := tls.Client(b, &tls.Config{Time: func() time.Time { return loaded.Leaf.NotBefore.Add(time.Hour) }, ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS13})
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

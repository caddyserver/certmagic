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
//
// The second mode registers a disposable account and requests a certificate.
// Neither mode installs a trust root or modifies the default issuers.
func TestMagnoliaACME(t *testing.T) {
	mode := os.Getenv("CERTMAGIC_TEST_MAGNOLIA")
	if testing.Short() || (mode != "directory" && mode != "issue") {
		t.Skip("set CERTMAGIC_TEST_MAGNOLIA to directory or issue for the live Magnolia test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cfg := &Config{Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger}
	issuer := NewACMEIssuer(cfg, ACMEIssuer{
		CA:          "https://acme.insecure.exp.magnolia-ca.dev/directory",
		DNS01Solver: magnoliaSolver{},
	})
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

	const name = "certmagic.example"
	key, err := DefaultKeyGenerator.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	csr, err := cfg.generateCSR(key, []string{name}, false)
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
	loaded, err := makeCertificate(issued.Certificate, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.Leaf.VerifyHostname(name); err != nil {
		t.Fatal(err)
	}
}

// The experimental service approves challenges without DNS updates.
// Supply only a DNS solver so the test never starts a public listener.
type magnoliaSolver struct{}

func (magnoliaSolver) Present(context.Context, acme.Challenge) error { return nil }
func (magnoliaSolver) CleanUp(context.Context, acme.Challenge) error { return nil }

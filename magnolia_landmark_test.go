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

//go:build go1.27 && acmez_mtc

package certmagic

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/mholt/acmez/v3/acme"
)

// Requires the optional alternate API in mholt/acmez#68.
func TestMagnoliaLandmark(t *testing.T) {
	standalone, landmark := magnoliaFixture(t, "standalone"), magnoliaFixture(t, "landmark")
	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"newNonce":"http://%s/nonce","newAccount":"http://%s/account","newOrder":"http://%s/order"}`, r.Host, r.Host, r.Host)
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
		case "/cert":
			w.Header().Set("Link", `</landmark>;rel="acme-optional-alternate"`)
			w.Write(standalone)
		case "/landmark":
			if polls.Add(1) == 1 {
				w.Header().Set("Retry-After", "3285")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Write(landmark)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	issuer := NewACMEIssuer(&Config{Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger}, ACMEIssuer{CA: srv.URL + "/directory"})
	client, err := issuer.newBasicACMEClient()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account := acme.Account{PrivateKey: key, Location: srv.URL + "/account"}
	ctx := t.Context()
	chains, err := client.GetCertificateChain(ctx, account, srv.URL+"/cert")
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 || len(chains[0].OptionalAlternates) != 1 || polls.Load() != 0 {
		t.Fatal("expected one certificate and one deferred alternate")
	}
	first := chains[0]
	url := first.OptionalAlternates[0]
	_, err = client.GetCertificateChain(ctx, account, url)
	var pending *acme.CertificatePendingError
	if !errors.As(err, &pending) || pending.RetryAfter.IsZero() {
		t.Fatalf("expected pending certificate with retry time, got %v", err)
	}
	// Simulate the next poll without waiting for a real landmark.
	chains, err = client.GetCertificateChain(ctx, account, url)
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 || bytes.Equal(first.ChainPEM, chains[0].ChainPEM) {
		t.Fatal("expected a distinct landmark certificate")
	}
	for i, c := range []acme.Certificate{first, chains[0]} {
		want := []string{"84854c868d1f02", "84854c868d1f0201011b"}[i]
		if fmt.Sprintf("%x", c.TrustAnchorID) != want || len(c.TrustAnchorGroups) == 0 {
			t.Fatalf("unexpected trust anchor metadata for %x", c.TrustAnchorID)
		}
		checkMagnoliaCertificate(t, ctx, c.ChainPEM, magnoliaFixture(t, "key"))
	}
}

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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mholt/acmez/v3/acme"
)

type testAccountSigner struct{ crypto.Signer }

func newTestAccountSigner(t *testing.T) *testAccountSigner {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testAccountSigner{key}
}

func TestACMEAccountSigner(t *testing.T) {
	for _, tc := range []struct {
		name                                 string
		existing, lookupOnly, refused, stale bool
	}{
		{name: "new account"},
		{name: "stale registration", stale: true},
		{name: "existing account", existing: true},
		{name: "explicit lookup", lookupOnly: true, existing: true},
		{name: "lookup never registers", lookupOnly: true},
		{name: "other errors stop registration", refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lookups, registrations, orders atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				base := "http://" + r.Host
				w.Header().Set("Replay-Nonce", "bm9uY2U")
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/directory":
					json.NewEncoder(w).Encode(map[string]string{"newAccount": base + "/account", "newNonce": base + "/nonce", "newOrder": base + "/order"})
				case "/nonce":
				case "/order":
					var jws struct{ Protected string }
					if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
						t.Error(err)
						return
					}
					raw, err := base64.RawURLEncoding.DecodeString(jws.Protected)
					if err != nil {
						t.Error(err)
						return
					}
					var header struct{ Kid string }
					if err := json.Unmarshal(raw, &header); err != nil {
						t.Error(err)
						return
					}
					want, problem := base+"/acct/old", acme.ProblemTypeAccountDoesNotExist
					if orders.Add(1) > 1 {
						want, problem = base+"/acct/1", acme.ProblemTypeUnauthorized
					}
					if header.Kid != want {
						t.Errorf("order kid = %q, want %q", header.Kid, want)
					}
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{"type": problem})
				case "/account":
					var jws struct{ Payload string }
					if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
						t.Error(err)
						return
					}
					data, err := base64.RawURLEncoding.DecodeString(jws.Payload)
					if err != nil {
						t.Error(err)
						return
					}
					var body struct {
						OnlyReturnExisting     bool
						Contact                []string
						ExternalAccountBinding json.RawMessage
						TermsOfServiceAgreed   bool
					}
					if err := json.Unmarshal(data, &body); err != nil {
						t.Error(err)
						return
					}
					if body.OnlyReturnExisting {
						lookups.Add(1)
						if !tc.existing {
							problem := acme.ProblemTypeAccountDoesNotExist
							if tc.refused {
								problem = acme.ProblemTypeUnauthorized
							}
							w.Header().Set("Content-Type", "application/problem+json")
							w.WriteHeader(http.StatusBadRequest)
							json.NewEncoder(w).Encode(map[string]string{"type": problem})
							return
						}
					} else {
						registrations.Add(1)
						if len(body.Contact) != 1 || body.Contact[0] != "mailto:test@example.com" || !body.TermsOfServiceAgreed || len(body.ExternalAccountBinding) == 0 {
							t.Error("missing contact, terms agreement or EAB")
						}
					}
					w.Header().Set("Location", base+"/acct/1")
					fmt.Fprint(w, `{"status":"valid"}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			ctx := t.Context()
			storage := &FileStorage{Path: t.TempDir()}
			env := testEnv(storage)
			key := newTestAccountSigner(t)
			hooks := 0
			iss := &ACMEIssuer{
				CA: srv.URL + "/directory",
				Account: ACMEAccountConfig{
					Key: key,
					OnNew: func(_ context.Context, _ *ACMEIssuer, acct acme.Account) (acme.Account, error) {
						hooks++
						if acct.PrivateKey != key {
							t.Error("unexpected signer")
						}
						acct.Contact = []string{"mailto:test@example.com"}
						return acct, nil
					},
					ExternalAccount: &acme.EAB{KeyID: "example", MACKey: "dGVzdA"},
				},
			}
			if tc.lookupOnly {
				iss.Account.Key = nil
			}

			var acct acme.Account
			var err error
			if tc.stale {
				if err := iss.saveSignerAccount(ctx, env, iss.CA, acme.Account{Location: srv.URL + "/acct/old", Status: "valid", PrivateKey: key}); err != nil {
					t.Fatal(err)
				}
				leafKey := newTestAccountSigner(t).Signer
				csr, err := GenerateCSR(leafKey, []string{"example.com"})
				if err != nil {
					t.Fatal(err)
				}
				_, _, issueErr := iss.doIssue(ctx, IssueRequest{
					Identifiers: []string{"example.com"},
					PrivateKey:  leafKey,
					CSR:         csr,
					Env:         env,
				})
				if orders.Load() != 2 || issueErr == nil {
					t.Fatalf("expected two order requests, got %d: %v", orders.Load(), issueErr)
				}
			}
			if tc.lookupOnly {
				acct, err = iss.GetAccountWithKey(ctx, env, key)
			} else {
				var client *acmeClient
				client, err = iss.newACMEClientWithAccount(ctx, env, false, false)
				if err == nil {
					acct = client.account
				}
			}
			wantRegistrations := 0
			if !tc.existing && !tc.lookupOnly && !tc.refused {
				wantRegistrations = 1
			}
			if lookups.Load() != 1 || int(registrations.Load()) != wantRegistrations || hooks != wantRegistrations {
				t.Fatalf("lookups=%d registrations=%d hooks=%d err=%v", lookups.Load(), registrations.Load(), hooks, err)
			}
			if tc.refused || tc.lookupOnly && !tc.existing {
				var problem acme.Problem
				if !errors.As(err, &problem) {
					t.Fatalf("expected ACME problem, got %v", err)
				}
				return
			}
			if err != nil || acct.PrivateKey != key || acct.Location != srv.URL+"/acct/1" {
				t.Fatalf("account location=%q err=%v", acct.Location, err)
			}

			next := &testAccountSigner{key.Signer}
			restarted := &ACMEIssuer{
				CA: srv.URL + "/directory",
				Account: ACMEAccountConfig{
					Key:             next,
					ExternalAccount: &acme.EAB{KeyID: "example", MACKey: "dGVzdA"},
				},
			}
			client, err := restarted.newACMEClientWithAccount(ctx, env, false, false)
			if err != nil {
				t.Fatal(err)
			}
			if client.account.PrivateKey != next || client.account.Location != acct.Location || lookups.Load() != 1 || int(registrations.Load()) != wantRegistrations {
				t.Fatal("did not reuse stored registration with supplied signer")
			}
			keys, err := storage.List(ctx, prefixACME, true)
			if err != nil {
				t.Fatal(err)
			}
			files := 0
			for _, k := range keys {
				info, err := storage.Stat(ctx, k)
				if err != nil {
					t.Fatal(err)
				}
				if info.IsTerminal {
					files++
					if !strings.HasSuffix(k, ".json") {
						t.Fatalf("unexpected file %s", k)
					}
				}
			}
			if files != 1 {
				t.Fatalf("stored %d files, want only registration metadata", files)
			}
		})
	}
}

func TestACMEAccountSignerIsolation(t *testing.T) {
	ctx := t.Context()
	key := newTestAccountSigner(t)
	other := newTestAccountSigner(t)
	const ca = "https://example.com/directory?env=prod"
	const testCA = "https://example.com/directory?env=test"
	env := testEnv(&FileStorage{Path: t.TempDir()})
	iss := &ACMEIssuer{CA: ca, TestCA: testCA, Account: ACMEAccountConfig{Key: key}}
	prod := acme.Account{Location: "https://example.com/account/1", PrivateKey: key, Status: "valid"}
	if err := iss.saveSignerAccount(ctx, env, ca, prod); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		directory string
		key       crypto.Signer
	}{{ca, other}, {testCA, key}} {
		acct, err := iss.loadSignerAccount(ctx, env, tc.directory, tc.key)
		if err != nil || acct.Location != "" || acct.PrivateKey != tc.key {
			t.Fatalf("unexpected registration %q: %v", acct.Location, err)
		}
	}
	if err := iss.deleteAccountLocally(ctx, env, ca, prod); err != nil {
		t.Fatal(err)
	}
	acct, err := iss.getAccountToUse(ctx, env, ca)
	if err != nil || acct.Status != "" || acct.PrivateKey != key {
		t.Fatalf("missing account must retain signer: %v", err)
	}
	iss.Account.KeyPEM = "conflict"
	if _, err := iss.getAccountToUse(ctx, env, ca); err == nil {
		t.Error("accepted conflicting key sources")
	}
	if _, err := iss.GetAccountWithKey(ctx, env, nil); err == nil {
		t.Error("accepted nil signer")
	}
}

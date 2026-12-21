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
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/mholt/acmez/v3/acme"
)

const dummyCA = "https://example.com/acme/directory"

func TestACMETerms(t *testing.T) {
	const terms = "https://example.com/terms"
	denied := errors.New("terms declined")
	for _, tc := range []struct {
		name                                string
		staging, decline, noTerms, implicit bool
	}{
		{name: "accept"},
		{name: "decline", decline: true},
		{name: "test CA", staging: true, decline: true},
		{name: "missing metadata", noTerms: true},
		{name: "implicit acceptance", implicit: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var registrations, nonces atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				base := "https://" + r.Host
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/directory", "/staging":
					dir := map[string]any{"newNonce": base + "/nonce", "newAccount": base + "/account", "newOrder": base + "/order"}
					if !tc.noTerms {
						dir["meta"] = map[string]string{"termsOfService": terms}
					}
					json.NewEncoder(w).Encode(dir)
				case "/nonce":
					nonces.Add(1)
					w.Header().Set("Replay-Nonce", "bm9uY2U")
				case "/account":
					registrations.Add(1)
					var jws struct{ Payload string }
					if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
						t.Error(err)
					}
					b, err := base64.RawURLEncoding.DecodeString(jws.Payload)
					if err != nil {
						t.Error(err)
					}
					var acct acme.Account
					if err := json.Unmarshal(b, &acct); err != nil || !acct.TermsOfServiceAgreed {
						t.Errorf("expected accepted terms, got %s (%v)", b, err)
					}
					w.Header().Set("Location", base+"/account/1")
					w.WriteHeader(http.StatusCreated)
					fmt.Fprint(w, `{"status":"valid"}`)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			checks, hooks := 0, 0
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			template := ACMEIssuer{
				CA:           srv.URL + "/directory",
				TestCA:       srv.URL + "/staging",
				TrustedRoots: roots,
				Agreed:       tc.decline,
				NewAccountFunc: func(_ context.Context, _ *ACMEIssuer, a acme.Account) (acme.Account, error) {
					hooks++
					if !tc.noTerms && !tc.implicit && checks != 1 {
						t.Error("registration hook ran before terms check")
					}
					return a, nil
				},
			}
			if !tc.implicit {
				template.CheckTerms = func(_ context.Context, directory, url string) error {
					checks++
					want := template.CA
					if tc.staging {
						want = template.TestCA
					}
					if directory != want || url != terms {
						t.Errorf("unexpected terms for %s: %s", directory, url)
					}
					if tc.decline {
						return denied
					}
					return nil
				}
			}
			iss := NewACMEIssuer(&Config{Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger}, template)

			ctx := t.Context()
			dir, err := iss.GetDirectory(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.noTerms && (dir.Meta == nil || dir.Meta.TermsOfService != terms) {
				t.Fatal("missing terms")
			}
			if checks+hooks != 0 || nonces.Load() != 0 || registrations.Load() != 0 {
				t.Fatal("directory discovery started registration")
			}
			_, err = iss.newACMEClientWithAccount(ctx, tc.staging, false)
			if tc.decline {
				if !errors.Is(err, denied) || checks != 1 || hooks != 0 || nonces.Load() != 0 || registrations.Load() != 0 {
					t.Fatalf("expected veto before registration, got %v, checks=%d hooks=%d registrations=%d", err, checks, hooks, registrations.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// Reusing the stored account must not repeat either callback.
			if _, err := iss.newACMEClientWithAccount(ctx, tc.staging, false); err != nil {
				t.Fatal(err)
			}
			want := 1
			if tc.noTerms || tc.implicit {
				want = 0
			}
			if checks != want || hooks != 1 || registrations.Load() != 1 {
				t.Fatalf("checks=%d hooks=%d registrations=%d", checks, hooks, registrations.Load())
			}
		})
	}
}

// Simulate another instance registering the account while we wait for the lock.
type termsRegistrationStorage struct {
	Storage
	onLock func(context.Context) error
}

func (s termsRegistrationStorage) Lock(ctx context.Context, key string) error {
	if err := s.onLock(ctx); err != nil {
		return err
	}
	return s.Storage.Lock(ctx, key)
}

func TestACMETermsAccountReload(t *testing.T) {
	storage := &termsRegistrationStorage{Storage: &FileStorage{Path: t.TempDir()}}
	iss := NewACMEIssuer(&Config{Storage: storage, Logger: defaultTestLogger}, ACMEIssuer{
		CA:         "https://example.invalid/directory",
		CheckTerms: func(context.Context, string, string) error { return errors.New("unexpected terms check") },
	})
	storage.onLock = func(ctx context.Context) error {
		acct, err := iss.newAccount(iss.getEmail())
		if err != nil {
			return err
		}
		acct.Status = "valid"
		acct.Location = "https://example.invalid/account/1"
		return iss.saveAccount(ctx, iss.CA, acct)
	}
	client, err := iss.newACMEClientWithAccount(t.Context(), false, false)
	if err != nil {
		t.Fatal(err)
	}
	if client.account.Status != "valid" {
		t.Fatal("did not reload registered account")
	}
}

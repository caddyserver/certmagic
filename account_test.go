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
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

type memoryStorage struct {
	contents []memoryStorageItem
}

type memoryStorageItem struct {
	key  string
	data []byte
}

func (m *memoryStorage) lookup(_ context.Context, key string) *memoryStorageItem {
	for _, item := range m.contents {
		if item.key == key {
			return &item
		}
	}
	return nil
}
func (m *memoryStorage) Delete(_ context.Context, key string) error {
	for i, item := range m.contents {
		if item.key == key {
			m.contents = append(m.contents[:i], m.contents[i+1:]...)
			return nil
		}
	}
	return fs.ErrNotExist
}
func (m *memoryStorage) Store(_ context.Context, key string, value []byte) error {
	for i, item := range m.contents {
		if item.key == key {
			m.contents[i].data = value
			return nil
		}
	}
	m.contents = append(m.contents, memoryStorageItem{key: key, data: value})
	return nil
}
func (m *memoryStorage) Exists(ctx context.Context, key string) bool {
	return m.lookup(ctx, key) != nil
}
func (m *memoryStorage) List(_ context.Context, path string, recursive bool) ([]string, error) {
	if recursive {
		panic("unimplemented")
	}
	var result []string
nextitem:
	for _, item := range m.contents {
		if !strings.HasPrefix(item.key, path+"/") {
			continue
		}
		name := strings.TrimPrefix(item.key, path+"/")
		if i := strings.Index(name, "/"); i >= 0 {
			name = name[:i]
		}
		for _, existing := range result {
			if existing == name {
				continue nextitem
			}
		}
		result = append(result, name)
	}
	return result, nil
}
func (m *memoryStorage) Load(ctx context.Context, key string) ([]byte, error) {
	if item := m.lookup(ctx, key); item != nil {
		return item.data, nil
	}
	return nil, fs.ErrNotExist
}
func (m *memoryStorage) Stat(ctx context.Context, key string) (KeyInfo, error) {
	if item := m.lookup(ctx, key); item != nil {
		return KeyInfo{Key: key, Size: int64(len(item.data))}, nil
	}
	return KeyInfo{}, fs.ErrNotExist
}
func (m *memoryStorage) Lock(context.Context, string) error   { return nil }
func (m *memoryStorage) Unlock(context.Context, string) error { return nil }

var _ Storage = (*memoryStorage)(nil)

type recordingStorage struct {
	Storage
	calls []recordedCall
}

func (r *recordingStorage) Delete(ctx context.Context, key string) error {
	r.record("Delete", key)
	return r.Storage.Delete(ctx, key)
}
func (r *recordingStorage) Exists(ctx context.Context, key string) bool {
	r.record("Exists", key)
	return r.Storage.Exists(ctx, key)
}
func (r *recordingStorage) List(ctx context.Context, path string, recursive bool) ([]string, error) {
	r.record("List", path, recursive)
	return r.Storage.List(ctx, path, recursive)
}
func (r *recordingStorage) Load(ctx context.Context, key string) ([]byte, error) {
	r.record("Load", key)
	return r.Storage.Load(ctx, key)
}
func (r *recordingStorage) Lock(ctx context.Context, name string) error {
	r.record("Lock", name)
	return r.Storage.Lock(ctx, name)
}
func (r *recordingStorage) Stat(ctx context.Context, key string) (KeyInfo, error) {
	r.record("Stat", key)
	return r.Storage.Stat(ctx, key)
}
func (r *recordingStorage) Store(ctx context.Context, key string, value []byte) error {
	r.record("Store", key)
	return r.Storage.Store(ctx, key, value)
}
func (r *recordingStorage) Unlock(ctx context.Context, name string) error {
	r.record("Unlock", name)
	return r.Storage.Unlock(ctx, name)
}

type recordedCall struct {
	name string
	args []any
}

func (r *recordingStorage) record(name string, args ...any) {
	r.calls = append(r.calls, recordedCall{name: name, args: args})
}

var _ Storage = (*recordingStorage)(nil)

func testEnv(storage Storage) IssuerEnv {
	return IssuerEnv{
		Storage:    storage,
		Challenges: NewChallengeRegistry(),
		Logger:     defaultTestLogger,
		locks:      newLockTracker(),
		discovered: newEmailCache(),
	}
}

func TestNewAccount(t *testing.T) {
	am := &ACMEIssuer{CA: dummyCA}
	email := "me@foobar.com"
	account, err := am.newAccount(email)
	if err != nil {
		t.Fatalf("Error creating account: %v", err)
	}
	if account.PrivateKey == nil {
		t.Error("Private key is nil")
	}
	if ecKey, ok := account.PrivateKey.(*ecdsa.PrivateKey); !ok || ecKey.Curve != elliptic.P384() {
		t.Errorf("Expected default account key to be ECDSA P-384, got %T", account.PrivateKey)
	}
	if account.Contact[0] != "mailto:"+email {
		t.Errorf("Expected email to be %s, got %s", email, account.Contact[0])
	}
	if account.Status != "" {
		t.Error("New account already has a status; it shouldn't")
	}
}

func TestSaveAccount(t *testing.T) {
	ctx := t.Context()
	am := &ACMEIssuer{CA: dummyCA}
	env := testEnv(&FileStorage{Path: t.TempDir()})

	email := "me@foobar.com"
	account, err := am.newAccount(email)
	if err != nil {
		t.Fatalf("Error creating account: %v", err)
	}
	if err := am.saveAccount(ctx, env, am.CA, account); err != nil {
		t.Fatalf("Error saving account: %v", err)
	}
	if _, err := am.loadOrCreateAccount(ctx, env, am.CA, email); err != nil {
		t.Errorf("Cannot access account data: %v", err)
	}
}

func TestGetAccountDoesNotAlreadyExist(t *testing.T) {
	ctx := t.Context()
	am := &ACMEIssuer{CA: dummyCA}
	env := testEnv(&FileStorage{Path: t.TempDir()})

	account, err := am.loadOrCreateAccount(ctx, env, am.CA, "account_does_not_exist@foobar.com")
	if err != nil {
		t.Fatalf("Error getting account: %v", err)
	}
	if account.PrivateKey == nil {
		t.Error("Expected account to have a private key")
	}
}

func TestGetAccountAlreadyExists(t *testing.T) {
	ctx := t.Context()
	am := &ACMEIssuer{CA: dummyCA}
	env := testEnv(&FileStorage{Path: t.TempDir()})

	email := "me@foobar.com"
	account, err := am.newAccount(email)
	if err != nil {
		t.Fatalf("Error creating account: %v", err)
	}
	if err := am.saveAccount(ctx, env, am.CA, account); err != nil {
		t.Fatalf("Error saving account: %v", err)
	}

	loadedAccount, err := am.loadOrCreateAccount(ctx, env, am.CA, email)
	if err != nil {
		t.Fatalf("Error getting account: %v", err)
	}
	if !privateKeysSame(account.PrivateKey, loadedAccount.PrivateKey) {
		t.Error("Expected private key to match after loading")
	}
	if !reflect.DeepEqual(account.Contact, loadedAccount.Contact) {
		t.Errorf("contacts mismatch: %v vs %v", account.Contact, loadedAccount.Contact)
	}
}

func TestGetAccountAlreadyExistsSkipsBroken(t *testing.T) {
	ctx := t.Context()
	am := &ACMEIssuer{CA: dummyCA}
	env := testEnv(&memoryStorage{})

	email := "me@foobar.com"
	_ = env.Storage.Store(ctx, am.storageKeyUserReg(am.CA, "notmeatall@foobar.com"), []byte("this is not a valid account"))

	account, err := am.newAccount(email)
	if err != nil {
		t.Fatal(err)
	}
	if err := am.saveAccount(ctx, env, am.CA, account); err != nil {
		t.Fatal(err)
	}

	keyBytes, err := PEMEncodePrivateKey(account.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	loadedAccount, err := am.GetAccount(ctx, env, keyBytes)
	if err != nil {
		t.Fatalf("Error getting account: %v", err)
	}
	if !privateKeysSame(account.PrivateKey, loadedAccount.PrivateKey) {
		t.Error("Expected private key to match after loading")
	}
	if !reflect.DeepEqual(account.Contact, loadedAccount.Contact) {
		t.Errorf("contacts mismatch: %v vs %v", account.Contact, loadedAccount.Contact)
	}
}

func TestGetAccountWithEmailAlreadyExists(t *testing.T) {
	ctx := t.Context()
	rs := &recordingStorage{Storage: &memoryStorage{}}
	am := &ACMEIssuer{CA: dummyCA}
	env := testEnv(rs)

	email := "me@foobar.com"
	account, err := am.newAccount(email)
	if err != nil {
		t.Fatal(err)
	}
	if err := am.saveAccount(ctx, env, am.CA, account); err != nil {
		t.Fatal(err)
	}

	am.Account.Email = email
	if err := am.setEmail(ctx, env, true); err != nil {
		t.Fatalf("setEmail: %v", err)
	}

	keyBytes, err := PEMEncodePrivateKey(account.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	loadedAccount, err := am.GetAccount(ctx, env, keyBytes)
	if err != nil {
		t.Fatalf("GetAccount: %v", err)
	}
	if !privateKeysSame(account.PrivateKey, loadedAccount.PrivateKey) {
		t.Error("Expected private key to match")
	}
	for _, call := range rs.calls {
		if call.name == "List" {
			t.Error("Unexpected List call")
		}
	}
}

func TestGetEmailFromUserInput(t *testing.T) {
	ctx := t.Context()
	am := &ACMEIssuer{CA: dummyCA}
	env := testEnv(&FileStorage{Path: t.TempDir()})

	origStdout := os.Stdout
	os.Stdout = nil
	t.Cleanup(func() { os.Stdout = origStdout })

	email := "test3@foo.com"
	origStdin := stdin
	stdin = bytes.NewBufferString(email + "\n")
	t.Cleanup(func() { stdin = origStdin })

	if err := am.setEmail(ctx, env, true); err != nil {
		t.Fatalf("setEmail: %v", err)
	}
	if am.getEmail() != email {
		t.Errorf("got %q, want %q", am.getEmail(), email)
	}
	if !am.isAgreed() {
		t.Error("expected agreed to be true")
	}
}

func TestGetEmailFromRecent(t *testing.T) {
	ctx := t.Context()
	fs := &FileStorage{Path: t.TempDir()}
	am := &ACMEIssuer{CA: dummyCA}
	env := testEnv(fs)

	for i, eml := range []string{
		"test4-1@foo.com",
		"test4-2@foo.com",
		"TEST4-3@foo.com",
	} {
		account, err := am.newAccount(eml)
		if err != nil {
			t.Fatal(err)
		}
		if err := am.saveAccount(ctx, env, am.CA, account); err != nil {
			t.Fatal(err)
		}
		userFolder := filepath.Join(fs.Path, am.storageKeyUserPrefix(am.CA, eml))
		f, err := os.Stat(userFolder)
		if err != nil {
			t.Fatal(err)
		}
		chTime := f.ModTime().Add(time.Duration(i) * time.Hour)
		if err := os.Chtimes(userFolder, chTime, chTime); err != nil {
			t.Fatal(err)
		}
	}

	if err := am.setEmail(ctx, env, true); err != nil {
		t.Fatalf("setEmail: %v", err)
	}
	if am.getEmail() != "test4-3@foo.com" {
		t.Errorf("got %q, want %q", am.getEmail(), "test4-3@foo.com")
	}
}

type accountSaveStorage struct {
	Storage
	key       string
	beforeKey func()
}

func (s accountSaveStorage) Store(ctx context.Context, key string, value []byte) error {
	if key == s.key {
		s.beforeKey()
	}
	return s.Storage.Store(ctx, key, value)
}

func TestGetEmailFromRecentIgnoresPartiallySavedAccount(t *testing.T) {
	for _, tc := range []struct{ name, email string }{
		{"no contact", ""},
		{"explicit contact", "ops+acme@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			base := &FileStorage{Path: t.TempDir()}
			am := &ACMEIssuer{CA: dummyCA}
			account, err := am.newAccount(tc.email)
			if err != nil {
				t.Fatal(err)
			}
			checked := false
			env := testEnv(base)
			saveEnv := env
			saveEnv.Storage = accountSaveStorage{
				Storage: base,
				key:     am.storageKeyUserPrivateKey(am.CA, tc.email),
				beforeKey: func() {
					if !base.Exists(ctx, am.storageKeyUserReg(am.CA, tc.email)) {
						t.Fatal("registration not written before key")
					}
					checked = true
					if err := am.setEmail(ctx, env, false); err != nil {
						t.Fatal(err)
					}
					if email := am.getEmail(); email != "" || env.discovered.get() != "" {
						t.Errorf("incomplete account supplied email %q, cached %q", email, env.discovered.get())
					}
				},
			}
			if err := am.saveAccount(ctx, saveEnv, am.CA, account); err != nil {
				t.Fatal(err)
			}
			if !checked {
				t.Fatal("lookup did not run during save")
			}
			if email, ok := am.mostRecentAccountEmail(ctx, env, am.CA); !ok || email != tc.email {
				t.Fatalf("completed account: got (%q, %v), want (%q, true)", email, ok, tc.email)
			}
		})
	}
}

func TestAccountKeySource(t *testing.T) {
	am := &ACMEIssuer{
		CA: dummyCA,
		Account: ACMEAccountConfig{
			KeySource: StandardKeyGenerator{KeyType: P521},
		},
	}
	acct, err := am.newAccount("ops@example.com")
	if err != nil {
		t.Fatalf("newAccount: %v", err)
	}
	ecKey, ok := acct.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P521() {
		t.Fatalf("got account key %T, want ECDSA P-521", acct.PrivateKey)
	}
}

func TestRolloverAccountKey(t *testing.T) {
	var rejectAlg bool
	var outerAlg, outerKid, innerAlg, innerAccount string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/directory":
			json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   base + "/nonce",
				"newAccount": base + "/account",
				"newOrder":   base + "/order",
				"keyChange":  base + "/key-change",
			})
		case "/nonce":
		case "/key-change":
			if rejectAlg {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]any{
					"type":       acme.ProblemTypeBadSignatureAlgorithm,
					"detail":     "unsupported JWS algorithm",
					"algorithms": []string{"ES384", "RS256"},
				})
				return
			}
			var outer struct{ Protected, Payload string }
			if err := json.NewDecoder(r.Body).Decode(&outer); err != nil {
				t.Error(err)
				return
			}
			rawOuterHead, _ := base64.RawURLEncoding.DecodeString(outer.Protected)
			var oHead struct{ Alg, Kid string }
			_ = json.Unmarshal(rawOuterHead, &oHead)
			outerAlg, outerKid = oHead.Alg, oHead.Kid

			rawInner, _ := base64.RawURLEncoding.DecodeString(outer.Payload)
			var inner struct{ Protected, Payload string }
			_ = json.Unmarshal(rawInner, &inner)
			rawInnerHead, _ := base64.RawURLEncoding.DecodeString(inner.Protected)
			var iHead struct{ Alg string }
			_ = json.Unmarshal(rawInnerHead, &iHead)
			innerAlg = iHead.Alg

			rawInnerPayload, _ := base64.RawURLEncoding.DecodeString(inner.Payload)
			var req struct{ Account string }
			_ = json.Unmarshal(rawInnerPayload, &req)
			innerAccount = req.Account
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := t.Context()
	storage := &FileStorage{Path: t.TempDir()}
	env := testEnv(storage)
	iss := &ACMEIssuer{
		CA: srv.URL + "/directory",
		Account: ACMEAccountConfig{
			Email: "ops@example.com",
		},
	}

	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	orig := acme.Account{
		Status:     acme.StatusValid,
		Contact:    []string{"mailto:ops@example.com"},
		Location:   srv.URL + "/acct/42",
		PrivateKey: oldKey,
	}
	if err := iss.saveAccount(ctx, env, iss.CA, orig); err != nil {
		t.Fatal(err)
	}

	if _, err := iss.RolloverAccountKey(ctx, env, oldKey); err == nil {
		t.Fatal("expected error rolling over to identical key")
	}

	rejectAlg = true
	_, err = iss.RolloverAccountKey(ctx, env, nil)
	var prob acme.Problem
	if !errors.As(err, &prob) || prob.Type != acme.ProblemTypeBadSignatureAlgorithm || len(prob.Algorithms) != 2 {
		t.Fatalf("got err=%v (prob=%+v), want badSignatureAlgorithm with 2 advertised algorithms", err, prob)
	}
	stillOld, err := iss.loadAccount(ctx, env, iss.CA, "ops@example.com")
	if err != nil || !privateKeysSame(stillOld.PrivateKey, oldKey) {
		t.Fatalf("failed rollover altered stored key: %v", err)
	}

	rejectAlg = false
	updated, err := iss.RolloverAccountKey(ctx, env, nil)
	if err != nil {
		t.Fatalf("RolloverAccountKey: %v", err)
	}
	if outerAlg != "ES256" || outerKid != orig.Location || innerAlg != "ES384" || innerAccount != orig.Location {
		t.Fatalf("unexpected keyChange JWS: outer=(%s,%s) inner=(%s,%s)", outerAlg, outerKid, innerAlg, innerAccount)
	}
	newEC, ok := updated.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || newEC.Curve != elliptic.P384() {
		t.Fatalf("got new key %T, want ECDSA P-384", updated.PrivateKey)
	}
	reloaded, err := iss.loadAccount(ctx, env, iss.CA, "ops@example.com")
	if err != nil || !privateKeysSame(reloaded.PrivateKey, updated.PrivateKey) {
		t.Fatalf("reloaded account does not match new key: %v", err)
	}

	iss.Account.Key = newEC
	if _, err := iss.RolloverAccountKey(ctx, env, nil); err == nil {
		t.Fatal("expected error when Account.Key is set")
	}
	iss.Account.Key = nil
	iss.Account.KeyPEM = "pem"
	if _, err := iss.RolloverAccountKey(ctx, env, nil); err == nil {
		t.Fatal("expected error when Account.KeyPEM is set")
	}
}

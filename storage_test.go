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
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"testing"
)

func TestPrefixAndKeyBuilders(t *testing.T) {
	am := &ACMEIssuer{CA: "https://example.com/acme-ca/directory"}

	base := path.Join("certificates", "example.com-acme-ca-directory")

	for i, testcase := range []struct {
		in, folder, certFile, keyFile, metaFile string
	}{
		{
			in:       "example.com",
			folder:   path.Join(base, "example.com"),
			certFile: path.Join(base, "example.com", "example.com.crt"),
			keyFile:  path.Join(base, "example.com", "example.com.key"),
			metaFile: path.Join(base, "example.com", "example.com.json"),
		},
		{
			in:       "*.example.com",
			folder:   path.Join(base, "wildcard_.example.com"),
			certFile: path.Join(base, "wildcard_.example.com", "wildcard_.example.com.crt"),
			keyFile:  path.Join(base, "wildcard_.example.com", "wildcard_.example.com.key"),
			metaFile: path.Join(base, "wildcard_.example.com", "wildcard_.example.com.json"),
		},
		{
			// prevent directory traversal! very important, esp. with on-demand TLS
			// see issue #2092
			in:       "a/../../../foo",
			folder:   path.Join(base, "afoo"),
			certFile: path.Join(base, "afoo", "afoo.crt"),
			keyFile:  path.Join(base, "afoo", "afoo.key"),
			metaFile: path.Join(base, "afoo", "afoo.json"),
		},
		{
			in:       "b\\..\\..\\..\\foo",
			folder:   path.Join(base, "bfoo"),
			certFile: path.Join(base, "bfoo", "bfoo.crt"),
			keyFile:  path.Join(base, "bfoo", "bfoo.key"),
			metaFile: path.Join(base, "bfoo", "bfoo.json"),
		},
		{
			in:       "c/foo",
			folder:   path.Join(base, "cfoo"),
			certFile: path.Join(base, "cfoo", "cfoo.crt"),
			keyFile:  path.Join(base, "cfoo", "cfoo.key"),
			metaFile: path.Join(base, "cfoo", "cfoo.json"),
		},
	} {
		if actual := StorageKeys.SiteCert(am.IssuerKey(), testcase.in); actual != testcase.certFile {
			t.Errorf("Test %d: site cert file: Expected '%s' but got '%s'", i, testcase.certFile, actual)
		}
		if actual := StorageKeys.SitePrivateKey(am.IssuerKey(), testcase.in); actual != testcase.keyFile {
			t.Errorf("Test %d: site key file: Expected '%s' but got '%s'", i, testcase.keyFile, actual)
		}
		if actual := StorageKeys.SiteMeta(am.IssuerKey(), testcase.in); actual != testcase.metaFile {
			t.Errorf("Test %d: site meta file: Expected '%s' but got '%s'", i, testcase.metaFile, actual)
		}
	}
}

// failingStorage fails to store the new value of failKey, before or after it is written.
type failingStorage struct {
	Storage
	failKey   string
	failValue string
	after     bool
	onFail    func()
}

func (s failingStorage) Store(ctx context.Context, key string, value []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if key != s.failKey || string(value) != s.failValue {
		return s.Storage.Store(ctx, key, value)
	}
	if s.after {
		if err := s.Storage.Store(ctx, key, value); err != nil {
			return err
		}
	}
	if s.onFail != nil {
		s.onFail()
	}
	return errors.New("injected store failure")
}

func (s failingStorage) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Storage.Delete(ctx, key)
}

func TestStoreTxFailureKeepsPreviousValues(t *testing.T) {
	keys := []string{"site/site.key", "site/site.crt", "site/site.json"}

	for _, existing := range [][]string{keys, nil, keys[:1]} {
		for _, failKey := range keys {
			for _, after := range []bool{false, true} {
				for _, canceled := range []bool{false, true} {
					name := fmt.Sprintf("existing=%d/fail=%s/after=%t/canceled=%t", len(existing), path.Ext(failKey), after, canceled)
					t.Run(name, func(t *testing.T) {
						ctx, cancel := context.WithCancel(context.Background())
						defer cancel()

						base := &FileStorage{Path: t.TempDir()}
						want := make(map[string]string)
						for _, key := range existing {
							want[key] = "old " + key
							if err := base.Store(ctx, key, []byte(want[key])); err != nil {
								t.Fatal(err)
							}
						}
						var all []keyValue
						for _, key := range keys {
							all = append(all, keyValue{key: key, value: []byte("new " + key)})
						}

						storage := failingStorage{Storage: base, failKey: failKey, failValue: "new " + failKey, after: after}
						if canceled {
							storage.onFail = cancel
						}
						if err := storeTx(ctx, storage, all); err == nil {
							t.Fatal("expected an error")
						}

						for _, key := range keys {
							got, err := base.Load(context.Background(), key)
							if value, ok := want[key]; ok {
								if err != nil || string(got) != value {
									t.Errorf("%s: got %q (error: %v), want %q", key, got, err, value)
								}
							} else if !errors.Is(err, fs.ErrNotExist) {
								t.Errorf("%s: got %q (error: %v), want no value", key, got, err)
							}
						}
					})
				}
			}
		}
	}
}

type unreadableStorage struct {
	Storage
	failKey string
}

func (s unreadableStorage) Load(ctx context.Context, key string) ([]byte, error) {
	if key == s.failKey {
		return nil, fmt.Errorf("loading %s: %w", key, fs.ErrPermission)
	}
	return s.Storage.Load(ctx, key)
}

func TestStoreTxReadFailureDoesNotWrite(t *testing.T) {
	ctx := t.Context()
	all := []keyValue{{"site.key", []byte("new key")}, {"site.crt", []byte("new cert")}, {"site.json", []byte("new metadata")}}
	for _, kv := range all {
		t.Run(kv.key, func(t *testing.T) {
			base := &FileStorage{Path: t.TempDir()}
			for _, item := range all {
				if err := base.Store(ctx, item.key, []byte("old")); err != nil {
					t.Fatal(err)
				}
			}
			storage := &recordingStorage{Storage: unreadableStorage{Storage: base, failKey: kv.key}}
			if err := storeTx(ctx, storage, all); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("got %v, want permission error", err)
			}
			for _, call := range storage.calls {
				if call.name == "Store" || call.name == "Delete" {
					t.Errorf("unexpected %s after incomplete snapshot", call.name)
				}
			}
		})
	}
}

func TestStoreTxReportsFailedRestore(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	base := &FileStorage{Path: t.TempDir()}
	if err := base.Store(ctx, "a", []byte("old")); err != nil {
		t.Fatal(err)
	}
	errRestore := errors.New("injected restore failure")
	storage := failingStorage{Storage: restoreFailer{base, errRestore}, failKey: "b", failValue: "new", onFail: cancel}
	err := storeTx(ctx, storage, []keyValue{{key: "a", value: []byte("new")}, {key: "b", value: []byte("new")}})
	if !errors.Is(err, errRestore) || !strings.Contains(err.Error(), "injected store failure") {
		t.Errorf("got error %v, want both the store and the restore failure", err)
	}
}

// restoreFailer fails to store the value "old".
type restoreFailer struct {
	Storage
	err error
}

func (s restoreFailer) Store(ctx context.Context, key string, value []byte) error {
	if string(value) == "old" {
		if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
			return errors.New("expected a live rollback context with a deadline")
		}
		return s.err
	}
	return s.Storage.Store(ctx, key, value)
}

// hookedStorage calls beforeStore before storing any
// value, which isn't stored if that returns an error.
type hookedStorage struct {
	Storage
	beforeStore func(key, value string) error
}

func (s hookedStorage) Store(ctx context.Context, key string, value []byte) error {
	if err := s.beforeStore(key, string(value)); err != nil {
		return err
	}
	return s.Storage.Store(ctx, key, value)
}

// If storage stalls for so long that our lock expires, another instance
// may have saved a newer set by the time that our write fails.
func TestStoreTxRollbackKeepsPeerValues(t *testing.T) {
	keys := []string{"site.key", "site.crt", "site.json"}
	for _, failKey := range keys {
		t.Run(failKey, func(t *testing.T) {
			ctx := t.Context()
			base := &FileStorage{Path: t.TempDir()}
			set := func(value string) (all []keyValue) {
				for _, key := range keys {
					all = append(all, keyValue{key, []byte(value)})
				}
				return all
			}
			if err := storeTx(ctx, base, set("old")); err != nil {
				t.Fatal(err)
			}
			storage := hookedStorage{base, func(key, value string) error {
				if key != failKey || value != "ours" {
					return nil
				}
				if err := storeTx(ctx, base, set("theirs")); err != nil {
					t.Error(err)
				}
				return errors.New("timeout")
			}}
			if err := storeTx(ctx, storage, set("ours")); err == nil {
				t.Fatal("expected an error")
			}
			for _, key := range keys {
				if got, err := base.Load(ctx, key); err != nil || string(got) != "theirs" {
					t.Errorf("%s: got %q (error: %v), want the value from the other instance", key, got, err)
				}
			}
		})
	}
}

// If storage is full, the previous key can't be restored either. The
// new one must not be left next to the previous certificate.
func TestStoreTxRollbackDeletesUnrestorableValue(t *testing.T) {
	ctx := t.Context()
	base := &FileStorage{Path: t.TempDir()}
	if err := storeTx(ctx, base, []keyValue{{"site.key", []byte("old")}, {"site.crt", []byte("old")}}); err != nil {
		t.Fatal(err)
	}
	full := false
	storage := hookedStorage{base, func(key, _ string) error {
		if full = full || key == "site.crt"; full {
			return errors.New("no space left")
		}
		return nil
	}}
	if err := storeTx(ctx, storage, []keyValue{{"site.key", []byte("new")}, {"site.crt", []byte("new")}}); err == nil {
		t.Fatal("expected an error")
	}
	if got, err := base.Load(ctx, "site.key"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("key: got %q (error: %v), want no value", got, err)
	}
	if got, err := base.Load(ctx, "site.crt"); err != nil || string(got) != "old" {
		t.Errorf("certificate: got %q (error: %v), want the previous value", got, err)
	}
}

// commitThenFailStorage saves values for failKey, but always reports an error.
type commitThenFailStorage struct {
	Storage
	failKey string
}

func (s commitThenFailStorage) Store(ctx context.Context, key string, value []byte) error {
	if err := s.Storage.Store(ctx, key, value); err != nil {
		return err
	}
	if key == s.failKey {
		return errors.New("timeout")
	}
	return nil
}

// Restoring a value can also succeed despite an error. It must not be deleted then.
func TestStoreTxRollbackKeepsRestoredValue(t *testing.T) {
	keys := []string{"site.key", "site.crt", "site.json"}
	for _, failKey := range keys {
		t.Run(failKey, func(t *testing.T) {
			ctx := t.Context()
			base := &FileStorage{Path: t.TempDir()}
			var updated []keyValue
			for _, key := range keys {
				if err := base.Store(ctx, key, []byte("old")); err != nil {
					t.Fatal(err)
				}
				updated = append(updated, keyValue{key, []byte("new")})
			}
			if err := storeTx(ctx, commitThenFailStorage{base, failKey}, updated); err == nil {
				t.Fatal("expected an error")
			}
			for _, key := range keys {
				if got, err := base.Load(ctx, key); err != nil || string(got) != "old" {
					t.Errorf("%s: got %q (error: %v), want the previous value", key, got, err)
				}
			}
		})
	}
}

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

// Package storagetest provides conformance tests for CertMagic storage backends.
package storagetest

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
)

// TestStorage checks the behavior of a [certmagic.Storage] implementation.
// Each subtest calls newStorage for an empty, isolated backend. The factory
// should register any necessary cleanup with t.Cleanup. The tests write and
// delete keys and acquire locks. Never use a production backend.
func TestStorage(t *testing.T, newStorage func(t *testing.T) certmagic.Storage) {
	t.Helper()
	t.Run("StoreLoadDelete", func(t *testing.T) {
		s := newStorage(t)
		ctx := t.Context()
		const key = "dir/key"
		for _, value := range [][]byte{{0, 1, 255}, {}, []byte("replacement")} {
			store(t, s, key, value)
			checkValue(t, s, key, value)
		}
		if err := s.Delete(ctx, key); err != nil {
			t.Fatal(err)
		}
		checkMissing(t, s, key)
		if err := s.Delete(ctx, key); err != nil {
			t.Errorf("deleting an already deleted key: %v", err)
		}
	})

	t.Run("Missing", func(t *testing.T) {
		s := newStorage(t)
		checkMissing(t, s, "missing")
		if _, err := s.List(t.Context(), "missing", false); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("List(missing) error = %v, want fs.ErrNotExist", err)
		}
	})

	t.Run("Hierarchy", func(t *testing.T) {
		s := newStorage(t)
		ctx := t.Context()
		for _, key := range []string{"dir/k1", "dir/k/2", "directory/other"} {
			store(t, s, key, []byte(key))
		}
		for _, key := range []string{"dir", "dir/k", "dir/k/2"} {
			if !s.Exists(ctx, key) {
				t.Errorf("Exists(%q) = false", key)
			}
			info, err := s.Stat(ctx, key)
			if err != nil {
				t.Fatalf("Stat(%q): %v", key, err)
			}
			terminal := key == "dir/k/2"
			if info.Key != key || info.IsTerminal != terminal {
				t.Errorf("Stat(%q) = %+v, want Key %q and IsTerminal %t", key, info, key, terminal)
			}
		}
		if keys, err := s.List(ctx, "", true); err != nil {
			t.Errorf("List of the storage root: %v", err)
		} else {
			for _, key := range []string{"dir/k1", "dir/k/2", "directory/other"} {
				if !slices.Contains(keys, key) {
					t.Errorf("List of the storage root = %q, missing %q", keys, key)
				}
			}
		}
		for _, recursive := range []bool{false, true} {
			keys, err := s.List(ctx, "dir", recursive)
			if err != nil {
				t.Fatalf("List(dir, %t): %v", recursive, err)
			}
			want := []string{"dir/k", "dir/k1"}
			if recursive {
				want = []string{"dir/k", "dir/k/2", "dir/k1"}
			}
			slices.Sort(keys)
			if !slices.Equal(keys, want) {
				t.Errorf("List(dir, %t) = %q, want %q (in any order)", recursive, keys, want)
			}
		}
		if err := s.Delete(ctx, "dir"); err != nil {
			t.Fatal(err)
		}
		if s.Exists(ctx, "dir") {
			t.Error("deleted directory still exists")
		}
		checkMissing(t, s, "dir/k1")
		checkMissing(t, s, "dir/k/2")
		checkValue(t, s, "directory/other", []byte("directory/other"))
	})

	t.Run("ConcurrentStore", func(t *testing.T) {
		s := newStorage(t)
		ctx := t.Context()
		a := bytes.Repeat([]byte("a"), 4096)
		b := bytes.Repeat([]byte("b"), 8192)
		store(t, s, "key", a)
		// Torn values are only visible for an instant, so try repeatedly,
		// and read while the writes are ongoing as well as after them.
		for range 50 {
			done := make(chan error, 2)
			for _, value := range [][]byte{a, b} {
				go func() { done <- s.Store(ctx, "key", value) }()
			}
			for pending := 2; ; {
				got, err := s.Load(ctx, "key")
				if err != nil {
					t.Fatalf("Load during concurrent writes: %v", err)
				}
				if !bytes.Equal(got, a) && !bytes.Equal(got, b) {
					t.Fatalf("concurrent writes exposed a value of %d bytes matching neither input", len(got))
				}
				if pending == 0 {
					break // that was the last read after both writes
				}
				// Don't read all the time, since that can block writes.
				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("Store: %v", err)
					}
					pending--
				case <-time.After(time.Millisecond):
				}
			}
		}
	})

	t.Run("Lock", func(t *testing.T) {
		s := newStorage(t)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		const name = "test-lock"
		if err := s.Lock(ctx, name); err != nil {
			t.Fatal(err)
		}
		// Waiters must honor cancellation while the lock is held. A canceled
		// waiter must not release the lock either, so the second one has to
		// wait too.
		for range 2 {
			wait, stop := context.WithTimeout(ctx, 100*time.Millisecond)
			done := lockAsync(wait, s, name)
			select {
			case err := <-done:
				if err == nil || wait.Err() == nil {
					t.Errorf("contended Lock returned %v, expected it to wait for cancellation", err)
				}
			case <-ctx.Done():
				t.Error("contended Lock ignored cancellation")
			}
			stop()
		}
		// A waiter must get the lock once it is released.
		done := lockAsync(ctx, s, name)
		select {
		case err := <-done:
			t.Errorf("Lock returned %v while the lock was held", err)
			done = nil
		case <-time.After(100 * time.Millisecond):
		}
		if err := s.Unlock(t.Context(), name); err != nil {
			t.Fatal(err)
		}
		if ctx.Err() != nil {
			return
		}
		if done != nil {
			if err := <-done; err != nil {
				t.Fatalf("waiting for released lock: %v", err)
			}
		}
		if err := s.Lock(ctx, name); err != nil {
			t.Fatalf("reacquiring released lock: %v", err)
		}
		if err := s.Unlock(t.Context(), name); err != nil {
			t.Fatal(err)
		}
	})
}

// lockAsync acquires the lock and releases it again right away.
// Even a broken implementation that acquires it late won't hold it.
func lockAsync(ctx context.Context, s certmagic.Storage, name string) <-chan error {
	done := make(chan error, 1)
	go func() {
		err := s.Lock(ctx, name)
		if err == nil {
			err = s.Unlock(context.WithoutCancel(ctx), name)
		}
		done <- err
	}()
	return done
}

func store(t *testing.T, s certmagic.Storage, key string, value []byte) {
	t.Helper()
	if err := s.Store(t.Context(), key, value); err != nil {
		t.Fatalf("Store(%q): %v", key, err)
	}
}

func checkValue(t *testing.T, s certmagic.Storage, key string, want []byte) {
	t.Helper()
	got, err := s.Load(t.Context(), key)
	if err != nil {
		t.Fatalf("Load(%q): %v", key, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("Load(%q) = %q, want %q", key, got, want)
	}
}

func checkMissing(t *testing.T, s certmagic.Storage, key string) {
	t.Helper()
	ctx := t.Context()
	if s.Exists(ctx, key) {
		t.Errorf("Exists(%q) = true for missing key", key)
	}
	if _, err := s.Load(ctx, key); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Load(%q) error = %v, want fs.ErrNotExist", key, err)
	}
	if _, err := s.Stat(ctx, key); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Stat(%q) error = %v, want fs.ErrNotExist", key, err)
	}
}

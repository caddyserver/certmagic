package certmagic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/synctest"
	"time"
)

// A crash during refresh can leave a lock file without usable timestamps.
// Backdate the file to model a stale lock without sleeping.
func TestFileStorageLockUnreadableLockfile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{name: "empty"},
		{name: "missing timestamps", content: []byte("{}")},
		{
			name: "truncated",
			// left behind if a process dies between the truncate and the
			// write in updateLockfileFreshness
			content: []byte(`{"created":"2024-01-01T00:00:00Z","upda`),
		},
		{
			name: "zero-filled",
			// some file systems leave a zero-filled file after a crash
			// instead of a truncated one
			content: make([]byte, 98),
		},
		{
			name: "partially decodable",
			// the decoder can populate Created before it trips over a
			// corrupted Updated, so a decodable prefix must not make a
			// corrupt lock file look fresh
			content: []byte(fmt.Sprintf(`{"created":%q,"updated":"not-a-timestamp"}`,
				time.Now().Format(time.RFC3339Nano))),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := &FileStorage{Path: t.TempDir()}
			const name = "issue_cert_example.com"

			lockFile := s.lockFilename(name)
			if err := os.MkdirAll(filepath.Dir(lockFile), 0700); err != nil {
				t.Fatalf("creating lock dir: %v", err)
			}
			if err := os.WriteFile(lockFile, tc.content, 0600); err != nil {
				t.Fatalf("writing unreadable lock file: %v", err)
			}

			past := time.Now().Add(-3 * lockFreshnessInterval)
			if err := os.Chtimes(lockFile, past, past); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()

			if ok, err := s.TryLock(ctx, name); err != nil || !ok {
				t.Fatalf("TryLock on stale lock: got %v, %v; want true, nil", ok, err)
			}

			// the unreadable lock file must have been replaced by a valid one
			contents, err := os.ReadFile(lockFile)
			if err != nil {
				t.Fatalf("reading acquired lock file: %v", err)
			}
			var meta lockMeta
			if err := json.Unmarshal(contents, &meta); err != nil {
				t.Fatalf("lock file was not replaced with valid metadata: %v (contents: %q)", err, contents)
			}

			if meta.Created.IsZero() || fileLockIsStale(meta) {
				t.Fatal("new lock is not fresh")
			}
			if err := s.Unlock(ctx, name); err != nil {
				t.Fatalf("Unlock(): %v", err)
			}
		})
	}
}

// A writer may be paused between truncating and rewriting a live lock.
func TestFileStorageLockDuringRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &FileStorage{Path: t.TempDir()}
		const name = "refresh"
		filename := s.lockFilename(name)
		if err := os.MkdirAll(s.lockDir(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filename, []byte(`{"updated":`), 0600); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if err := os.Chtimes(filename, now, now); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), lockFreshnessInterval)
		defer cancel()
		// Let the refresher observe the unlock before leaving the fake clock.
		defer func() {
			synctest.Wait()
			time.Sleep(2 * lockFreshnessInterval)
		}()
		if err := s.Lock(ctx, name); !errors.Is(err, context.DeadlineExceeded) {
			if err == nil {
				_ = s.Unlock(t.Context(), name)
			}
			t.Fatalf("Lock during refresh: got %v, want deadline exceeded", err)
		}
		if _, err := os.Stat(filename); err != nil {
			t.Fatal(err)
		}
		recoveryCtx, stop := context.WithTimeout(t.Context(), 3*lockFreshnessInterval)
		defer stop()
		if err := s.Lock(recoveryCtx, name); err != nil {
			t.Fatal(err)
		}
		if err := s.Unlock(t.Context(), name); err != nil {
			t.Fatal(err)
		}
	})
}

// A directory at the lock path fails to read. Even if its timestamp is
// old, a filesystem error must not authorize deleting it.
func TestFileStorageLockReadError(t *testing.T) {
	s := &FileStorage{Path: t.TempDir()}
	const name = "read-error"
	filename := s.lockFilename(name)
	if err := os.MkdirAll(filename, 0700); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-3 * lockFreshnessInterval)
	if err := os.Chtimes(filename, past, past); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.TryLock(t.Context(), name); ok || err == nil {
		t.Fatalf("TryLock on directory: got %v, %v; want false and a read error", ok, err)
	}
	if info, err := os.Stat(filename); err != nil || !info.IsDir() {
		t.Fatalf("lock directory no longer present: %v", err)
	}
}

// After releasing a lock, we must not refresh the lock file of
// another process, or the lock is stuck if that process crashes.
func TestFileStorageLockRefreshOnlyOwn(t *testing.T) {
	const name = "test"
	s := &FileStorage{Path: t.TempDir()}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()

		// our own lock is kept fresh
		if err := s.Lock(ctx, name); err != nil {
			t.Fatal(err)
		}
		time.Sleep(4 * lockFreshnessInterval)
		if ok, err := s.TryLock(ctx, name); ok || err != nil {
			t.Fatalf("lock while held = %v, %v", ok, err)
		}
		if err := s.Unlock(ctx, name); err != nil {
			t.Fatal(err)
		}

		// another process takes the lock before our
		// refresh goroutine notices, and then crashes
		time.Sleep(time.Millisecond)
		now := time.Now()
		b, err := json.Marshal(lockMeta{Created: now, Updated: now})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.lockFilename(name), b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.Lock(ctx, name); err != nil {
			t.Fatalf("lock of crashed process did not become stale: %v", err)
		}
		if waited := time.Since(now); waited < 2*lockFreshnessInterval {
			t.Errorf("took over a fresh lock after %v", waited)
		}
		if err := s.Unlock(ctx, name); err != nil {
			t.Fatal(err)
		}
		// let the refresh goroutine exit before leaving virtual time
		time.Sleep(2 * lockFreshnessInterval)
	})
}

// An Unlock can race with the refresh goroutine holding the lock file
// open, causing the removal to fail (a sharing violation on Windows).
// Even then, releasing the lock must stop the refresh so the lock
// becomes stale and can be taken over.
func TestFileStorageLockUnlockStopsRefreshWhenRemoveFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &FileStorage{Path: t.TempDir()}
		const name = "unlock-remove-failure"
		ctx, cancel := context.WithTimeout(t.Context(), 4*lockFreshnessInterval)
		defer cancel()

		if err := s.Lock(ctx, name); err != nil {
			t.Fatal(err)
		}
		filename := s.lockFilename(name)
		t.Cleanup(func() {
			// Let any surviving refresh goroutine notice the lock is gone.
			_ = os.Chmod(s.lockDir(), 0700)
			for range 10 {
				if err := os.Remove(filename); err == nil || os.IsNotExist(err) {
					break
				}
				time.Sleep(lockFreshnessInterval)
			}
			time.Sleep(2 * lockFreshnessInterval)
		})

		before, err := readLockMeta(filename)
		if err != nil {
			t.Fatal(err)
		}

		unblock := blockLockfileRemoval(t, s, filename)
		err = s.Unlock(ctx, name)
		unblock()
		if err == nil {
			t.Fatal("Unlock succeeded, want a removal error")
		}

		// Wait past the point where a still-running refresh goroutine
		// would have updated the lock and kept it fresh.
		time.Sleep(3 * lockFreshnessInterval)

		after, err := readLockMeta(filename)
		if err != nil {
			t.Fatalf("reading lock file after failed Unlock: %v", err)
		}
		if !after.Updated.Equal(before.Updated) {
			t.Fatalf("lock file was refreshed after Unlock: updated %v -> %v", before.Updated, after.Updated)
		}
		if !fileLockIsStale(after) {
			t.Fatalf("lock is still fresh after Unlock (updated %v)", after.Updated)
		}

		// The stale lock must be recoverable by a later Lock.
		if err := s.Lock(ctx, name); err != nil {
			t.Fatalf("taking over lock after failed Unlock: %v", err)
		}
		if err := s.Unlock(ctx, name); err != nil {
			t.Fatalf("Unlock after takeover: %v", err)
		}
	})
}

// blockLockfileRemoval makes removing filename fail and returns a
// function that allows removal again. On Windows it holds an open
// handle, as a concurrent lock refresh does; elsewhere it removes write
// permission from the lock directory while leaving the file writable.
func blockLockfileRemoval(t *testing.T, s *FileStorage, filename string) func() {
	t.Helper()
	if runtime.GOOS == "windows" {
		f, err := os.OpenFile(filename, os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("opening lock file: %v", err)
		}
		return func() {
			if err := f.Close(); err != nil {
				t.Errorf("closing lock file: %v", err)
			}
		}
	}
	dir := s.lockDir()
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatalf("making lock directory read-only: %v", err)
	}
	return func() {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Errorf("restoring lock directory permissions: %v", err)
		}
	}
}

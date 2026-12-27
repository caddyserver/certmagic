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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/caddyserver/certmagic/internal/atomicfile"
)

// FileStorage facilitates forming file paths derived from a root
// directory. It is used to get file paths in a consistent,
// cross-platform way or persisting ACME assets on the file system.
// The presence of a lock file for a given key indicates a lock
// is held and is thus unavailable.
//
// Locks are created atomically by relying on the file system to
// enforce the O_EXCL flag. Acquirers that are forcefully terminated
// will not have a chance to clean up their locks before they exit,
// so locks may become stale. That is why, while a lock is actively
// held, the contents of the lockfile are updated with the current
// timestamp periodically. If another instance tries to acquire the
// lock but fails, it can see if the timestamp within is still fresh.
// If so, it patiently waits by polling occasionally. Otherwise,
// the stale lockfile is deleted, essentially forcing an unlock.
//
// While locking is atomic, unlocking is not perfectly atomic. File
// systems offer native atomic operations when creating files, but
// not necessarily when deleting them. It is theoretically possible
// for two instances to discover the same stale lock and both proceed
// to delete it, but if one instance is able to delete the lockfile
// and create a new one before the other one calls delete, then the
// new lock file created by the first instance will get deleted by
// mistake. This does mean that mutual exclusion is not guaranteed
// to be perfectly enforced in the presence of stale locks. One
// alternative is to lock the unlock operation by using ".unlock"
// files; and we did this for some time, but those files themselves
// may become stale, leading applications into infinite loops if
// they always expect the unlock file to be deleted by the instance
// that created it. We instead prefer the simpler solution that
// implies imperfect mutual exclusion if locks become stale, but
// that is probably less severe a consequence than infinite loops.
//
// See https://github.com/caddyserver/caddy/issues/4448 for discussion.
// See commit 468bfd25e452196b140148928cdd1f1a2285ae4b for where we
// switched away from using .unlock files.
type FileStorage struct {
	Path string
}

// Exists returns true if key exists in s.
func (s *FileStorage) Exists(_ context.Context, key string) bool {
	_, err := os.Stat(s.Filename(key))
	return !errors.Is(err, fs.ErrNotExist)
}

// Store saves value at key.
func (s *FileStorage) Store(_ context.Context, key string, value []byte) error {
	filename := s.Filename(key)
	err := os.MkdirAll(filepath.Dir(filename), 0700)
	if err != nil {
		return err
	}
	fp, err := atomicfile.New(filename, 0o600)
	if err != nil {
		return err
	}
	_, err = fp.Write(value)
	if err != nil {
		// cancel the write
		fp.Cancel()
		return err
	}
	// close, thereby flushing the write
	return fp.Close()
}

// Load retrieves the value at key.
func (s *FileStorage) Load(_ context.Context, key string) ([]byte, error) {
	// i believe it's possible for the read call to error but still return bytes, in event of something like a shortread?
	// therefore, i think it's appropriate to not return any bytes to avoid downstream users of the package erroniously believing that
	// bytes read + error is a valid response (it should not be)
	xs, err := atomicfile.ReadFile(s.Filename(key))
	if err != nil {
		return nil, err
	}
	return xs, nil
}

// Delete deletes the value at key.
func (s *FileStorage) Delete(_ context.Context, key string) error {
	return os.RemoveAll(s.Filename(key))
}

// List returns all keys that match prefix.
func (s *FileStorage) List(ctx context.Context, prefix string, recursive bool) ([]string, error) {
	var keys []string
	walkPrefix := s.Filename(prefix)

	err := filepath.Walk(walkPrefix, func(fpath string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info == nil {
			return fmt.Errorf("%s: file info is nil", fpath)
		}
		if fpath == walkPrefix {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		suffix, err := filepath.Rel(walkPrefix, fpath)
		if err != nil {
			return fmt.Errorf("%s: could not make path relative: %v", fpath, err)
		}
		keys = append(keys, path.Join(prefix, filepath.ToSlash(suffix)))

		if !recursive && info.IsDir() {
			return filepath.SkipDir
		}
		return nil
	})

	return keys, err
}

// Stat returns information about key.
func (s *FileStorage) Stat(_ context.Context, key string) (KeyInfo, error) {
	fi, err := os.Stat(s.Filename(key))
	if err != nil {
		return KeyInfo{}, err
	}
	return KeyInfo{
		Key:        key,
		Modified:   fi.ModTime(),
		Size:       fi.Size(),
		IsTerminal: !fi.IsDir(),
	}, nil
}

// Filename returns the key as a path on the file
// system prefixed by s.Path.
func (s *FileStorage) Filename(key string) string {
	return filepath.Join(s.Path, filepath.FromSlash(key))
}

// obtainLock will attempt to obtain a lock for the given name up to the
// number of attempts given.
// if attempts is negative then it will try forever.
func (s *FileStorage) obtainLock(ctx context.Context, name string, attempts int) (bool, error) {
	filename := s.lockFilename(name)

	for {
		// if attempts is negative then we should allow the loop
		// to retry until the context is done, otherwise we decrement
		// the remaining attempts if there are any here to ensure we
		// don't miss it due to continue statements throughout the loop
		switch {
		case attempts == 0:
			return false, nil

		case attempts > 0:
			attempts--
		}

		err := createLockfile(filename)
		if err == nil {
			// got the lock, yay
			return true, nil
		}
		if !os.IsExist(err) {
			// unexpected error
			return false, fmt.Errorf("creating lock file: %v", err)
		}

		meta, err := readLockMeta(filename)
		switch {
		case os.IsNotExist(err):
			// must have just been removed; try again to create it
			continue

		case err != nil:
			// unexpected error
			return false, fmt.Errorf("accessing lock file: %w", err)

		case fileLockIsStale(meta):
			// lock file is stale - delete it and try again to obtain lock
			// (NOTE: locking becomes imperfect if lock files are stale; known solutions
			// either have potential to cause infinite loops, as in caddyserver/caddy#4448,
			// or must give up on perfect mutual exclusivity; however, these cases are rare,
			// so we prefer the simpler solution that avoids infinite loops)
			defaultLogger.Sugar().Infof("[%s] Lock for '%s' is stale (created: %s, last update: %s); removing then retrying: %s", s, name, meta.Created, meta.Updated, filename)
			if err = os.Remove(filename); err != nil { // hopefully we can replace the lock file quickly!
				if !errors.Is(err, fs.ErrNotExist) {
					return false, fmt.Errorf("unable to delete stale lockfile; deadlocked: %w", err)
				}
			}
			continue

		default:
			// lockfile exists and is not stale;
			// just wait a moment and try again,
			// or return if context cancelled
			select {
			case <-time.After(fileLockPollInterval):
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
	}
}

// Lock obtains a lock named by the given name. It blocks
// until the lock can be obtained or an error is returned.
func (s *FileStorage) Lock(ctx context.Context, name string) error {
	ok, err := s.obtainLock(ctx, name, -1)
	if !ok && err == nil {
		return errors.New("unable to obtain lock")
	}

	return err
}

// TryLock attempts to obtain a lock named by the given name.
// If the lock was obtained it will return true, otherwise it will
// return false along with any errors that may have occurred.
func (s *FileStorage) TryLock(ctx context.Context, name string) (bool, error) {
	return s.obtainLock(ctx, name, 2)
}

// Unlock releases the lock for name.
func (s *FileStorage) Unlock(_ context.Context, name string) error {
	filename := s.lockFilename(name)
	// Stop refreshing before removing: if the refresh goroutine holds
	// the file open, removal fails on Windows and the lock would never
	// become stale.
	stopLockRefresher(filename)
	return os.Remove(filename)
}

func (s *FileStorage) String() string {
	return "FileStorage:" + s.Path
}

func (s *FileStorage) lockFilename(name string) string {
	return filepath.Join(s.lockDir(), StorageKeys.Safe(name)+".lock")
}

func (s *FileStorage) lockDir() string {
	return filepath.Join(s.Path, "locks")
}

// readLockMeta reads the lock timestamps without mistaking a filesystem
// read error for a corrupt file.
func readLockMeta(filename string) (lockMeta, error) {
	f, err := os.Open(filename)
	if err != nil {
		return lockMeta{}, err
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, 2048))
	if err != nil {
		return lockMeta{}, err
	}
	var meta lockMeta
	if err := json.Unmarshal(data, &meta); err == nil && (!meta.Created.IsZero() || !meta.Updated.IsZero()) {
		return meta, nil
	}

	// Refresh truncates the file before rewriting it (#232). A partial
	// write can be transient or survive a crash. Use the file's mtime
	// for the usual stale check, ignoring any partially decoded fields.
	info, err := f.Stat()
	if err != nil {
		return lockMeta{}, err
	}
	return lockMeta{Updated: info.ModTime()}, nil
}

func fileLockIsStale(meta lockMeta) bool {
	ref := meta.Updated
	if ref.IsZero() {
		ref = meta.Created
	}
	// since updates are exactly every lockFreshnessInterval,
	// add a grace period for the actual file read+write to
	// take place
	return time.Since(ref) > lockFreshnessInterval*2
}

// createLockfile atomically creates the lockfile
// identified by filename. A successfully created
// lockfile should be removed with removeLockfile.
func createLockfile(filename string) error {
	created := time.Now()
	err := atomicallyCreateFile(filename, &lockMeta{Created: created, Updated: created})
	if err != nil {
		return err
	}

	startLockRefresher(filename, created)

	return nil
}

// lockRefreshers tracks the refresh goroutine started for each lock
// acquired by this process, keyed by lock file path, so that Unlock can
// stop the refresh even if removing the lock file fails.
var (
	lockRefreshersMu sync.Mutex
	lockRefreshers   = make(map[string]*lockRefresher)
)

// lockRefresher is the refresh goroutine of an acquired lock.
type lockRefresher struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// startLockRefresher starts refreshing the lock file at filename until
// the lock is released or replaced.
func startLockRefresher(filename string, created time.Time) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &lockRefresher{cancel: cancel, done: make(chan struct{})}

	lockRefreshersMu.Lock()
	if old := lockRefreshers[filename]; old != nil {
		old.cancel()
	}
	lockRefreshers[filename] = r
	lockRefreshersMu.Unlock()

	go func() {
		defer func() {
			lockRefreshersMu.Lock()
			if lockRefreshers[filename] == r {
				delete(lockRefreshers, filename)
			}
			lockRefreshersMu.Unlock()
			close(r.done)
		}()
		keepLockfileFresh(ctx, filename, created)
	}()
}

// stopLockRefresher stops the refresh goroutine for filename, if any,
// and waits for it to finish so that it no longer holds the lock file
// open when Unlock removes it.
func stopLockRefresher(filename string) {
	lockRefreshersMu.Lock()
	r := lockRefreshers[filename]
	delete(lockRefreshers, filename)
	lockRefreshersMu.Unlock()
	if r == nil {
		return
	}
	r.cancel()
	<-r.done
}

// keepLockfileFresh continuously updates the lock file
// at filename with the current timestamp. It stops
// when the lock is released (the context is canceled, or
// the file disappears), when the file was created at a
// different time (lock released and acquired again, maybe
// by another process that relies on it becoming stale if
// it crashes), or when there is an error at any point.
// Since it polls
// every lockFreshnessInterval, this function might
// not terminate until up to lockFreshnessInterval after
// the lock is released.
func keepLockfileFresh(ctx context.Context, filename string, created time.Time) {
	defer func() {
		if err := recover(); err != nil {
			buf := make([]byte, stackTraceBufferSize)
			buf = buf[:runtime.Stack(buf, false)]
			defaultLogger.Sugar().Errorf("active locking: %v\n%s", err, buf)
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(lockFreshnessInterval):
		}
		done, err := updateLockfileFreshness(filename, created)
		if err != nil {
			defaultLogger.Sugar().Errorf("Keeping lock file fresh: %v - terminating lock maintenance (lockfile: %s)", err, filename)
			return
		}
		if done {
			return
		}
	}
}

// updateLockfileFreshness updates the lock file at filename
// with the current timestamp if it is the one that was created
// at the given time. It returns true if the parent loop can
// terminate (i.e. no more need to update the lock).
func updateLockfileFreshness(filename string, created time.Time) (bool, error) {
	f, err := os.OpenFile(filename, os.O_RDWR, 0644)
	if os.IsNotExist(err) {
		return true, nil // lock released
	}
	if err != nil {
		return true, err
	}
	defer f.Close()

	// read contents
	metaBytes, err := io.ReadAll(io.LimitReader(f, 2048))
	if err != nil {
		return true, err
	}
	var meta lockMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		// see issue #232: this can error if the file is empty,
		// which happens sometimes when the disk is REALLY slow
		return true, err
	}

	if !meta.Created.Equal(created) {
		return true, nil // someone else's lock
	}

	// truncate file and reset I/O offset to beginning
	if err := f.Truncate(0); err != nil {
		return true, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return true, err
	}

	// write updated timestamp
	meta.Updated = time.Now()
	if err = json.NewEncoder(f).Encode(meta); err != nil {
		return false, err
	}

	// sync to device; we suspect that sometimes file systems
	// (particularly AWS EFS) don't do this on their own,
	// leaving the file empty when we close it; see
	// https://github.com/caddyserver/caddy/issues/3954
	return false, f.Sync()
}

// atomicallyCreateFile atomically creates the file
// identified by filename if it doesn't already exist,
// and writes the lock info to it, if any.
func atomicallyCreateFile(filename string, lockInfo *lockMeta) error {
	// no need to check this error, we only really care about the file creation error
	_ = os.MkdirAll(filepath.Dir(filename), 0700)
	f, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if lockInfo != nil {
		if err := json.NewEncoder(f).Encode(lockInfo); err != nil {
			return err
		}
		// see https://github.com/caddyserver/caddy/issues/3954
		if err := f.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// homeDir returns the best guess of the current user's home
// directory from environment variables. If unknown, "." (the
// current directory) is returned instead.
func homeDir() string {
	home := os.Getenv("HOME")
	if home == "" && runtime.GOOS == "windows" {
		drive := os.Getenv("HOMEDRIVE")
		path := os.Getenv("HOMEPATH")
		home = drive + path
		if drive == "" || path == "" {
			home = os.Getenv("USERPROFILE")
		}
	}
	if home == "" {
		home = "."
	}
	return home
}

func dataDir() string {
	if xdgData := os.Getenv("XDG_DATA_HOME"); xdgData != "" {
		return filepath.Join(xdgData, "certmagic")
	}
	legacy := filepath.Join(homeDir(), ".local", "share", "certmagic")
	if runtime.GOOS == "windows" {
		return windowsDataDir(legacy)
	}
	return legacy
}

func windowsDataDir(legacy string) string {
	appData := os.Getenv("APPDATA")
	if !filepath.IsAbs(appData) {
		return legacy
	}
	// Only switch defaults if the old path is definitely absent. An
	// inaccessible store must not look like a fresh installation. Never
	// move files here: this runs at package initialization, even for
	// applications that supply their own storage.
	if _, err := os.Lstat(legacy); !errors.Is(err, fs.ErrNotExist) {
		return legacy
	}
	return filepath.Join(appData, "certmagic")
}

// lockMeta is written into a lock file.
type lockMeta struct {
	Created time.Time `json:"created,omitempty"`
	Updated time.Time `json:"updated,omitempty"`
}

// lockFreshnessInterval is how often to update
// a lock's timestamp. Locks with a timestamp
// more than this duration in the past (plus a
// grace period for latency) can be considered
// stale.
const lockFreshnessInterval = 5 * time.Second

// fileLockPollInterval is how frequently
// to check the existence of a lock file
const fileLockPollInterval = 1 * time.Second

// Interface guard
var _ Storage = (*FileStorage)(nil)

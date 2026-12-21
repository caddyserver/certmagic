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

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package certmagic

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Retain each open file until its owner releases it. Independent opens
// contend even within one process. Keep FileStorage itself copyable.
var nativeLocks sync.Map // nativeLockKey -> *os.File

type nativeLockKey struct {
	storage *FileStorage
	name    string
}

func (s *FileStorage) nativeLock(ctx context.Context, name string, wait bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := os.MkdirAll(s.lockDir(), 0700); err != nil {
		return false, err
	}
	// Keep the inode stable across acquisitions. Unlinking it would let a
	// newcomer lock a different inode while another process still has this one.
	// Open for writing too, as required by exclusive flock over Linux NFS.
	filename := filepath.Join(s.lockDir(), StorageKeys.Safe(name)+".flock")
	f, err := os.OpenFile(filename, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return false, err
	}
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		switch err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err {
		case nil:
			nativeLocks.Store(nativeLockKey{s, name}, f)
			f = nil
			return true, nil
		case unix.EINTR:
			continue
		case unix.EWOULDBLOCK:
			if !wait {
				return false, nil
			}
		default:
			return false, fmt.Errorf("flock %s: %w", filename, err)
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(fileLockPollInterval):
		}
	}
}

func (s *FileStorage) nativeUnlock(name string) error {
	f, ok := nativeLocks.LoadAndDelete(nativeLockKey{s, name})
	if !ok {
		return fmt.Errorf("native lock %q not held", name)
	}
	return f.(*os.File).Close()
}

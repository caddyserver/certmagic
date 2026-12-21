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
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestNativeLocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a := &FileStorage{Path: t.TempDir(), UseNativeLocks: true}
	b := &FileStorage{Path: a.Path, UseNativeLocks: true}
	const key = "issuance_example.com"
	if err := a.Lock(ctx, key); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, ok := nativeLocks.Load(nativeLockKey{a, key}); ok {
			a.Unlock(ctx, key)
		}
	}()
	for _, s := range []*FileStorage{a, b} {
		if ok, err := s.TryLock(ctx, key); err != nil || ok {
			t.Fatalf("contended TryLock = %v, %v", ok, err)
		}
	}
	if err := b.Unlock(ctx, key); err == nil {
		t.Fatal("another instance released our lock")
	}
	short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stop()
	if err := b.Lock(short, key); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended Lock = %v", err)
	}
	if ok, err := b.TryLock(short, "free"); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled TryLock = %v, %v", ok, err)
	}
	checkIndependent := func(s *FileStorage, name string) {
		t.Helper()
		if ok, err := s.TryLock(ctx, name); !ok || err != nil {
			t.Fatalf("independent TryLock = %v, %v", ok, err)
		}
		if err := s.Unlock(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	checkIndependent(b, "other")
	checkIndependent(&FileStorage{Path: t.TempDir(), UseNativeLocks: true}, key)

	filename := filepath.Join(a.lockDir(), key+".flock")
	before, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Unlock(ctx, key); err != nil {
		t.Fatal(err)
	}
	if ok, err := b.TryLock(ctx, key); !ok || err != nil {
		t.Fatalf("reacquire = %v, %v", ok, err)
	}
	if err := b.Unlock(ctx, key); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Stat(filename); err != nil || !os.SameFile(before, after) {
		t.Fatal("lock file was replaced or removed")
	}
}

func TestNativeLockProcessExit(t *testing.T) {
	const key = "shared"
	const env = "CERTMAGIC_TEST_NATIVE_LOCK_DIR"
	if dir := os.Getenv(env); dir != "" {
		s := &FileStorage{Path: dir, UseNativeLocks: true}
		if ok, err := s.TryLock(t.Context(), key); !ok || err != nil {
			t.Fatalf("child lock = %v, %v", ok, err)
		}
		os.Stdout.Write([]byte{1})
		io.Copy(io.Discard, os.Stdin)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	s := &FileStorage{Path: t.TempDir(), UseNativeLocks: true}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeLockProcessExit$")
	cmd.Env = append(os.Environ(), env+"="+s.Path)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	var ready [1]byte
	if _, err := io.ReadFull(stdout, ready[:]); err != nil || ready[0] != 1 {
		t.Fatalf("child did not acquire lock: %v", err)
	}
	// A pause longer than the old heartbeat timeout must not allow takeover.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(s.lockDir(), key+".flock"), old, old); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.TryLock(ctx, key); ok || err != nil {
		t.Fatalf("lock held by child = %v, %v", ok, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected killed child")
	}
	if ok, err := s.TryLock(ctx, key); !ok || err != nil {
		t.Fatalf("lock after process death = %v, %v", ok, err)
	}
	if err := s.Unlock(ctx, key); err != nil {
		t.Fatal(err)
	}
}

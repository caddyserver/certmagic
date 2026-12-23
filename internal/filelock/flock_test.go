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

package filelock

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNativeLocks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	filename := filepath.Join(t.TempDir(), "locks", "test")
	a, err := Acquire(ctx, filename)
	if err != nil {
		t.Fatal(err)
	}
	if lock, err := TryAcquire(ctx, filename); lock != nil || err != nil {
		t.Fatalf("contended TryAcquire = %v, %v", lock, err)
	}
	short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stop()
	if _, err := Acquire(short, filename); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended Acquire = %v", err)
	}
	if lock, err := TryAcquire(short, "free"); lock != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("canceled TryAcquire = %v, %v", lock, err)
	}
	before, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Release(); err != nil {
		t.Fatal(err)
	}
	b, err := TryAcquire(ctx, filename)
	if err != nil || b == nil {
		t.Fatalf("reacquire = %v, %v", b, err)
	}
	if err := b.Release(); err != nil {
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
		filename := filepath.Join(dir, key)
		holder, err := TryAcquire(t.Context(), filename)
		if holder == nil || err != nil {
			t.Fatalf("child lock = %v, %v", holder, err)
		}
		defer holder.Release()
		os.Stdout.Write([]byte{1})
		io.Copy(io.Discard, os.Stdin)
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	filename := filepath.Join(dir, key)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeLockProcessExit$")
	cmd.Env = append(os.Environ(), env+"="+dir)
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
	if err := os.Chtimes(filename, old, old); err != nil {
		t.Fatal(err)
	}
	if ok, err := TryAcquire(ctx, filename); ok != nil || err != nil {
		t.Fatalf("lock held by child = %v, %v", ok, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("expected killed child")
	}
	ok, err := TryAcquire(ctx, filename)
	if ok == nil || err != nil {
		t.Fatalf("lock after process death = %v, %v", ok, err)
	}
	if err := ok.Release(); err != nil {
		t.Fatal(err)
	}
}

// A child process has a copy of the descriptor until it executes
// its program, which must not keep a released lock busy.
func TestNativeLockReleaseInherited(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "test")
	lock, err := TryAcquire(t.Context(), filename)
	if lock == nil || err != nil {
		t.Fatalf("lock = %v, %v", lock, err)
	}
	inherited, err := unix.Dup(int(lock.file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(inherited) }()
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	again, err := TryAcquire(t.Context(), filename)
	if again == nil || err != nil {
		t.Fatalf("lock after release = %v, %v", again, err)
	}
	if err := again.Release(); err != nil {
		t.Fatal(err)
	}
}

package certmagic_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/caddyserver/certmagic"
	"github.com/caddyserver/certmagic/internal/testutil"
	"github.com/caddyserver/certmagic/storagetest"
)

func TestFileStorage(t *testing.T) {
	storagetest.TestStorage(t, func(t *testing.T) certmagic.Storage {
		return &certmagic.FileStorage{Path: t.TempDir()}
	})
}

func TestFileStorageStoreLoadRace(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp(os.TempDir(), "certmagic*")
	testutil.RequireNoError(t, err, "allocating tmp dir")
	defer os.RemoveAll(tmpDir)
	s := &certmagic.FileStorage{
		Path: tmpDir,
	}
	a := bytes.Repeat([]byte("a"), 4096*1024)
	b := bytes.Repeat([]byte("b"), 4096*1024)
	err = s.Store(ctx, "foo", a)
	testutil.RequireNoError(t, err)
	done := make(chan struct{})
	go func() {
		err := s.Store(ctx, "foo", b)
		testutil.RequireNoError(t, err)
		close(done)
	}()
	dat, err := s.Load(ctx, "foo")
	<-done
	testutil.RequireNoError(t, err)
	testutil.RequireEqualValues(t, 4096*1024, len(dat))
}

func TestFileStorageWriteLock(t *testing.T) {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp(os.TempDir(), "certmagic*")
	testutil.RequireNoError(t, err, "allocating tmp dir")
	defer os.RemoveAll(tmpDir)
	s := &certmagic.FileStorage{
		Path: tmpDir,
	}
	// cctx is a cancelled ctx. so if we can't immediately get the lock, it will fail
	cctx, cn := context.WithCancel(ctx)
	cn()
	// should success
	err = s.Lock(cctx, "foo")
	testutil.RequireNoError(t, err)
	// should fail
	err = s.Lock(cctx, "foo")
	testutil.RequireError(t, err)

	err = s.Unlock(cctx, "foo")
	testutil.RequireNoError(t, err)
	// shouldn't fail
	err = s.Lock(cctx, "foo")
	testutil.RequireNoError(t, err)

	err = s.Unlock(cctx, "foo")
	testutil.RequireNoError(t, err)
}

func TestFileStorageNativeLocks(t *testing.T) {
	ctx := t.Context()
	a := &certmagic.FileStorage{Path: t.TempDir(), UseNativeLocks: true}
	b := &certmagic.FileStorage{Path: a.Path, UseNativeLocks: true}
	const key = "issuance_example.com"
	if err := a.Lock(ctx, key); err != nil {
		if errors.Is(err, errors.ErrUnsupported) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	for _, s := range []*certmagic.FileStorage{a, b} {
		if ok, err := s.TryLock(ctx, key); err != nil || ok {
			t.Fatalf("contended TryLock = %v, %v", ok, err)
		}
	}
	if err := b.Unlock(ctx, key); err == nil {
		t.Fatal("another instance released our lock")
	}
	check := func(s *certmagic.FileStorage, name string) {
		t.Helper()
		if ok, err := s.TryLock(ctx, name); !ok || err != nil {
			t.Fatalf("TryLock = %v, %v", ok, err)
		}
		if err := s.Unlock(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	check(b, "other")
	check(&certmagic.FileStorage{Path: t.TempDir(), UseNativeLocks: true}, key)
	if err := a.Unlock(ctx, key); err != nil {
		t.Fatal(err)
	}
	check(b, key)
}

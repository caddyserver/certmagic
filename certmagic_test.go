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
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

var defaultTestLogger = slog.New(slog.DiscardHandler)

func newTestManager(t *testing.T, opts Options) *Manager {
	t.Helper()
	if opts.Storage == nil {
		opts.Storage = &FileStorage{Path: t.TempDir()}
	}
	if opts.Logger == nil {
		opts.Logger = defaultTestLogger
	}
	if !opts.DisableMaintenance && opts.RenewCheckInterval == 0 {
		opts.DisableMaintenance = true
	}
	mgr, err := New(opts)
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	t.Cleanup(func() {
		_ = mgr.Close(t.Context())
	})
	return mgr
}

func TestDataDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", "")
	t.Setenv("XDG_DATA_HOME", "")
	legacy := filepath.Join(home, ".local", "share", "certmagic")
	if got := dataDir(); got != legacy {
		t.Fatalf("dataDir() = %q, want %q", got, legacy)
	}

	appData := t.TempDir()
	t.Setenv("APPDATA", appData)
	want := legacy
	if runtime.GOOS == "windows" {
		want = filepath.Join(appData, "certmagic")
	}
	if got := dataDir(); got != want {
		t.Fatalf("dataDir() = %q, want %q", got, want)
	}

	xdg := t.TempDir()
	t.Setenv("XDG_DATA_HOME", xdg)
	if got, want := dataDir(), filepath.Join(xdg, "certmagic"); got != want {
		t.Fatalf("dataDir() = %q, want %q", got, want)
	}
}

func TestWindowsDataDir(t *testing.T) {
	home := t.TempDir()
	legacy := filepath.Join(home, ".local", "share", "certmagic")
	appData := t.TempDir()
	current := filepath.Join(appData, "certmagic")
	check := func(want string) {
		t.Helper()
		if got := windowsDataDir(legacy); got != want {
			t.Fatalf("windowsDataDir() = %q, want %q", got, want)
		}
	}
	t.Setenv("APPDATA", "")
	check(legacy)
	t.Setenv("APPDATA", "relative")
	check(legacy)
	t.Setenv("APPDATA", appData)
	check(current)
	if _, err := os.Stat(current); !os.IsNotExist(err) {
		t.Fatalf("choosing a default should not create storage: %v", err)
	}
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	check(legacy)
	if err := os.Mkdir(current, 0700); err != nil {
		t.Fatal(err)
	}
	check(legacy)
}

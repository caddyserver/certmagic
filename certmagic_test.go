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
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var defaultTestLogger = zap.New(zapcore.NewCore(
	zapcore.NewConsoleEncoder(zap.NewDevelopmentEncoderConfig()),
	os.Stderr,
	zap.DebugLevel,
))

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

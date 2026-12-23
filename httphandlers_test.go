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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type loadResultStorage struct {
	Storage
	data []byte
	err  error
}

func (s loadResultStorage) Load(context.Context, string) ([]byte, error) {
	return s.data, s.err
}

type captureLogHandler struct {
	mu      sync.Mutex
	records []slog.Record
}

func (h *captureLogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *captureLogHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.records = append(h.records, r.Clone())
	h.mu.Unlock()
	return nil
}
func (h *captureLogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureLogHandler) WithGroup(string) slog.Handler      { return h }

func TestHTTPChallengeHandlerNoOp(t *testing.T) {
	am := &ACMEIssuer{CA: "https://example.com/acme/directory"}
	mgr := newTestManager(t, Options{Policy: Policy{Issuers: []Issuer{am}}})

	for _, u := range []string{
		"http://localhost/",
		"http://localhost/foo.html",
		"http://localhost/.git",
		"http://localhost/.well-known/",
		"http://localhost/.well-known/acme-challenging",
		"http://other/.well-known/acme-challenge/foo",
	} {
		req, err := http.NewRequest("GET", u, nil)
		if err != nil {
			t.Fatal(err)
		}
		rw := httptest.NewRecorder()
		if mgr.HandleHTTPChallenge(rw, req) {
			t.Errorf("got true for %s, want false", u)
		}
	}
}

func TestHTTPChallengeLookupLogLevel(t *testing.T) {
	tests := []struct {
		name          string
		storage       Storage
		cancelRequest bool
		wantLevel     slog.Level
	}{
		{
			name:      "no active challenge",
			storage:   &memoryStorage{},
			wantLevel: slog.LevelDebug,
		},
		{
			name: "empty challenge data",
			storage: loadResultStorage{
				Storage: &memoryStorage{},
				data:    []byte{},
			},
			wantLevel: slog.LevelWarn,
		},
		{
			name: "request canceled",
			storage: loadResultStorage{
				Storage: &memoryStorage{},
				err:     context.Canceled,
			},
			cancelRequest: true,
			wantLevel:     slog.LevelDebug,
		},
		{
			name: "storage operation canceled",
			storage: loadResultStorage{
				Storage: &memoryStorage{},
				err:     context.Canceled,
			},
			wantLevel: slog.LevelWarn,
		},
		{
			name: "storage failure",
			storage: loadResultStorage{
				Storage: &memoryStorage{},
				err:     errors.New("storage unavailable"),
			},
			wantLevel: slog.LevelWarn,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := &captureLogHandler{}
			logger := slog.New(handler)
			am := &ACMEIssuer{
				CA:     "https://example.com/acme/directory",
				Logger: logger,
			}
			env := IssuerEnv{Storage: tt.storage, Logger: logger}

			req := httptest.NewRequest(
				http.MethodGet,
				"http://example.com/.well-known/acme-challenge/token",
				nil,
			)
			if tt.cancelRequest {
				ctx, cancel := context.WithCancel(req.Context())
				cancel()
				req = req.WithContext(ctx)
			}
			if am.HandleHTTPChallenge(httptest.NewRecorder(), req, env) {
				t.Fatal("expected challenge request not to be handled")
			}

			var matched []slog.Record
			for _, rec := range handler.records {
				if rec.Message == "looking up info for HTTP challenge" {
					matched = append(matched, rec)
				}
			}
			if len(matched) != 1 {
				t.Fatalf("expected 1 challenge lookup log, got %d", len(matched))
			}
			if matched[0].Level != tt.wantLevel {
				t.Fatalf("got log level %s, want %s", matched[0].Level, tt.wantLevel)
			}
		})
	}
}

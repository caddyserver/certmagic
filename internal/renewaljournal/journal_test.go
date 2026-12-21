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

package renewaljournal

import (
	"context"
	"encoding/json"
	"io/fs"
	"testing"
	"testing/synctest"
	"time"
)

type memoryStore struct{ data []byte }

func (s *memoryStore) Load(_ context.Context, key string) ([]byte, error) {
	if key != Key || s.data == nil {
		return nil, fs.ErrNotExist
	}
	return s.data, nil
}
func (s *memoryStore) Store(_ context.Context, key string, data []byte) error {
	if key != Key {
		return fs.ErrInvalid
	}
	s.data = data
	return nil
}

func TestRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		s := new(memoryStore)
		record := func(name, old, next string) {
			t.Helper()
			if err := Record(ctx, s, []string{old}, Notice{Name: name, Issuer: "ca-" + next, Hash: next}); err != nil {
				t.Fatal(err)
			}
		}
		read := func() Journal {
			t.Helper()
			j, err := Read(ctx, s)
			if err != nil {
				t.Fatal(err)
			}
			return j
		}
		start := time.Now()
		record("site", "a", "b")
		time.Sleep(2 * time.Hour)
		record("other", "x", "y")
		record("site", "b", "c")
		record("site", "b", "c")
		j := read()
		if len(j) != 3 || j["a"].Hash != "c" || j["a"].Issuer != "ca-c" || !j["a"].Time.Equal(start) || j["b"].Hash != "c" || j["x"].Hash != "y" {
			t.Fatalf("missed rotation: %+v", j)
		}
		time.Sleep(23 * time.Hour)
		if j := read(); len(j) != 2 || j["a"].Hash != "" {
			t.Fatalf("expired record returned: %+v", j)
		}
		record("site", "d", "e")
		// The writer missed c. Readers on c must still learn about e.
		var persisted Journal
		if err := json.Unmarshal(s.data, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted) != 4 || persisted["a"].Hash != "" || persisted["c"].Hash != "e" || persisted["b"].Hash != "e" || persisted["d"].Hash != "e" {
			t.Fatalf("unexpected journal on disk: %+v", persisted)
		}
	})
}

func TestMalformedJournal(t *testing.T) {
	s := &memoryStore{data: []byte("{")}
	if err := Record(t.Context(), s, []string{"old"}, Notice{Hash: "new"}); err == nil || string(s.data) != "{" {
		t.Fatal("overwrote unreadable journal")
	}
}

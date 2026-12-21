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

// Package renewaljournal records short-lived certificate replacement
// notices for peers that share storage.
package renewaljournal

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"time"
)

// Key is also used to coordinate writers with the storage folder lock.
const Key = "maintenance/renewals.json"

type Storage interface {
	Load(context.Context, string) ([]byte, error)
	Store(context.Context, string, []byte) error
}

// Journal maps the old chain hash to its latest replacement.
type Journal map[string]Notice
type Notice struct {
	Name   string    `json:"name"`
	Issuer string    `json:"issuer"`
	Hash   string    `json:"hash"`
	Time   time.Time `json:"time"`
}

// Read returns only recent notices. Missing or empty journals are valid.
func Read(ctx context.Context, store Storage) (Journal, error) {
	data, err := store.Load(ctx, Key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j Journal
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, err
	}
	now := time.Now()
	for hash, n := range j {
		if now.Sub(n.Time) > 24*time.Hour {
			delete(j, hash)
		}
	}
	return j, nil
}

// Record publishes a renewal, which replaces the certificates with any of the
// previous hashes, and drops expired notices on the same write. The caller must hold the storage lock for Key across this operation.
func Record(ctx context.Context, store Storage, previousHashes []string, next Notice) error {
	j, err := Read(ctx, store)
	if err != nil {
		return err
	}
	if j == nil {
		j = make(Journal)
	}
	next.Time = time.Now().UTC()
	var previous string
	for hash, n := range j {
		if n.Name == next.Name {
			// Redirect missed rotations without extending older notices' lifetimes.
			previous = n.Hash
			n.Hash, n.Issuer = next.Hash, next.Issuer
			j[hash] = n
		}
	}
	// A peer may have renewed since this writer last polled.
	if previous != "" && previous != next.Hash {
		j[previous] = next
	}
	for _, hash := range previousHashes {
		if hash != "" && hash != next.Hash {
			j[hash] = next
		}
	}
	data, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return store.Store(ctx, Key, data)
}

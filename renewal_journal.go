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
	"io/fs"
	"reflect"
	"slices"
	"time"
)

const renewalJournalKey = "maintenance/renewals.json"

// Key notices by the old chain hash so a delayed poll can never replace
// an unrelated or already updated certificate with the same name.
type renewalJournal map[string]renewalNotice
type renewalNotice struct {
	Name   string    `json:"name"`
	Issuer string    `json:"issuer"`
	Hash   string    `json:"hash"`
	Time   time.Time `json:"time"`
}

func readRenewals(ctx context.Context, store Storage) (renewalJournal, error) {
	data, err := store.Load(ctx, renewalJournalKey)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var j renewalJournal
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, err
	}
	return j, nil
}

func (cfg *Config) publishRenewal(ctx context.Context, name string, r *managedRenewal) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return withStorageFolderLock(ctx, cfg.Storage, cfg.Logger, renewalJournalKey, func() error {
		j, err := readRenewals(ctx, cfg.Storage)
		if err != nil {
			return err
		}
		if j == nil {
			j = make(renewalJournal)
		}
		now := time.Now().UTC()
		next := renewalNotice{name, r.cert.issuerKey, r.cert.hash, now}
		var previous string
		for hash, n := range j {
			if now.Sub(n.Time) > 24*time.Hour {
				delete(j, hash)
				continue
			}
			if n.Name == name {
				// Direct peers that missed several rotations to the latest
				// result without extending the lifetime of the old notice.
				previous = n.Hash
				n.Hash, n.Issuer = next.Hash, next.Issuer
				j[hash] = n
			}
		}
		// A different node may have renewed since this writer last polled.
		if previous != "" && previous != next.Hash {
			j[previous] = next
		}
		j[r.old.hash] = next
		data, err := json.Marshal(j)
		if err != nil {
			return err
		}
		return cfg.Storage.Store(ctx, renewalJournalKey, data)
	})
}

// RefreshRenewals checks shared storage for recent forced renewals and
// reloads matching certificates in this cache, even if polling is disabled.
// It never requests issuance. It returns combined errors for failed reads
// and reloads, leaving those certificates in place. Success does not imply
// that a particular renewal was published or is still in the journal.
func (c *Cache) RefreshRenewals(ctx context.Context) error {
	c.mu.Lock()
	if c.journalRefresh == nil {
		c.journalRefresh = make(chan struct{}, 1)
	}
	gate := c.journalRefresh
	c.mu.Unlock()
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var errs []error
	// Snapshot just the stores. Never hold the cache lock during storage I/O.
	c.mu.RLock()
	stores := make([]reflect.Value, 0, len(c.journalStores))
	for s := range c.journalStores {
		stores = append(stores, s)
	}
	c.mu.RUnlock()
	for _, s := range stores {
		j, err := readRenewals(ctx, s.Interface().(Storage))
		if err != nil {
			errs = append(errs, fmt.Errorf("reading renewal journal: %w", err))
			continue
		}
		for hash, n := range j {
			if ctx.Err() != nil {
				return errors.Join(append(errs, ctx.Err())...)
			}
			if time.Since(n.Time) > 24*time.Hour {
				continue
			}
			c.mu.RLock()
			old := c.cache[hash]
			c.mu.RUnlock()
			if !old.managed || reflect.ValueOf(old.storage) != s || !slices.Contains(old.Names, n.Name) {
				continue
			}
			if err := c.applyRenewal(ctx, old, n); err != nil {
				errs = append(errs, fmt.Errorf("reloading forced renewal for %q: %w", n.Name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (c *Cache) applyRenewal(ctx context.Context, old Certificate, n renewalNotice) error {
	cfg, err := c.getConfig(old)
	if err != nil {
		return err
	}
	// Resolve the issuer through local policy. A name-only lookup might
	// select the still-valid certificate from a previous issuer.
	for _, issuer := range cfg.Issuers {
		if issuer.IssuerKey() != n.Issuer {
			continue
		}
		res, err := cfg.loadCertResource(ctx, issuer, n.Name, cfg.groundTruthStorage())
		if err != nil {
			return err
		}
		cert, err := cfg.managedCertificateFromResource(ctx, res)
		if err != nil {
			return err
		}
		if cert.hash != n.Hash {
			return fmt.Errorf("stored certificate does not match renewal notice")
		}
		r := managedRenewal{cfg: cfg, old: old, cert: cert}
		if err := r.checkReplacement(n.Name); err != nil {
			return err
		}
		return r.install()
	}
	return fmt.Errorf("renewal issuer %q is not configured", n.Issuer)
}

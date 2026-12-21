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
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/caddyserver/certmagic/internal/renewaljournal"
	"golang.org/x/net/idna"
)

// RenewOptions controls a single call to [Config.RenewManagedCertificate].
type RenewOptions struct {
	// RotateKey requests a new private key even when ReusePrivateKeys is
	// enabled. By default the config's key reuse policy applies.
	RotateKey bool
}

// RenewManagedCertificate forces one non-interactive renewal of an existing
// managed certificate and replaces it in this process's cache before returning.
// The caller must use the config responsible for name. Supply the exact
// managed name, including the wildcard if applicable. This method does not
// obtain a certificate for a missing name or expand wildcard matches.
//
// Peers sharing storage poll for forced renewals roughly once a minute
// by default, including for cached on-demand certificates. See
// [CacheOptions.RenewalJournalPollInterval]. Notifications are best effort
// and expire after 24 hours. A publication failure is logged and does not
// undo renewal. Verify each peer separately for urgent key rotations.
//
// Concurrent calls for the same config, name and options share one attempt.
// The first caller's context controls that attempt. Other callers can stop
// waiting by canceling their own contexts.
func (cfg *Config) RenewManagedCertificate(ctx context.Context, name string, opts RenewOptions) (Certificate, error) {
	name, err := idna.ToASCII(normalizedName(name))
	if err != nil {
		return Certificate{}, err
	}
	if err := ctx.Err(); err != nil {
		return Certificate{}, err
	}
	if err := cfg.checkIfCertShouldBeObtained(ctx, name, false); err != nil {
		return Certificate{}, err
	}

	cache := cfg.certCache
	cache.mu.Lock()
	if r := cache.renewals[name]; r != nil {
		cache.mu.Unlock()
		if r.cfg != cfg || r.opts != opts {
			return Certificate{}, fmt.Errorf("another renewal policy is active for %q", name)
		}
		select {
		case <-ctx.Done():
			return Certificate{}, ctx.Err()
		case <-r.done:
			return r.cert, r.err
		}
	}
	hashes := cache.cacheIndex[name]
	if len(hashes) != 1 || !cache.cache[hashes[0]].managed {
		cache.mu.Unlock()
		return Certificate{}, fmt.Errorf("expected one managed certificate cached for %q", name)
	}
	r := &managedRenewal{
		cfg: cfg, opts: opts, old: cache.cache[hashes[0]], done: make(chan struct{}),
		err: errors.New("renewal did not complete"), // for those waiting, in case of a panic
	}
	if cache.renewals == nil {
		cache.renewals = make(map[string]*managedRenewal)
	}
	cache.renewals[name] = r
	cache.mu.Unlock()

	defer func() {
		cache.mu.Lock()
		delete(cache.renewals, name)
		close(r.done)
		cache.mu.Unlock()
	}()

	// Override key reuse only for this call, leaving the shared config intact.
	local := *cfg
	if opts.RotateKey {
		local.ReusePrivateKeys = false
	}
	r.err = local.renewStoredCert(ctx, name, true, false, false, r)
	if r.err != nil {
		r.cert = Certificate{}
	}
	return r.cert, r.err
}

type managedRenewal struct {
	cfg  *Config
	opts RenewOptions
	old  Certificate
	done chan struct{}

	// Hash of the certificate that was replaced in storage, which is
	// different from old if a peer renewed it since we loaded that one.
	storedHash string

	cert Certificate
	err  error
}

func (r *managedRenewal) checkReplacement(name string) error {
	leaf := r.cert.Leaf
	if bytes.Equal(leaf.Raw, r.old.Leaf.Raw) {
		return fmt.Errorf("issuer returned the existing certificate for %q", name)
	}
	if r.opts.RotateKey && bytes.Equal(leaf.RawSubjectPublicKeyInfo, r.old.Leaf.RawSubjectPublicKeyInfo) {
		return fmt.Errorf("renewal did not rotate the key for %q", name)
	}
	if time.Now().Before(leaf.NotBefore) || r.cert.Expired() {
		return fmt.Errorf("replacement certificate for %q is outside its validity period", name)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		return fmt.Errorf("replacement certificate for %q: %v", name, err)
	}
	for _, san := range r.cert.Names {
		if strings.EqualFold(san, name) {
			return nil
		}
	}
	return fmt.Errorf("replacement certificate lacks exact name %q", name)
}

// install replaces the old certificate in the cache. If name is set, it
// replaces the managed certificate currently cached for it instead if
// the old one is gone, since maintenance may have just swapped it for one
// that was renewed right before this renewal.
func (r *managedRenewal) install(name string) error {
	cache := r.cfg.certCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	current, ok := cache.cache[r.old.hash]
	if !ok && name != "" {
		if hashes := cache.cacheIndex[name]; len(hashes) == 1 {
			current, ok = cache.cache[hashes[0]]
		}
	}
	// A config reload may have removed this certificate during issuance.
	if !ok || !current.managed {
		return fmt.Errorf("renewed certificate saved but original certificate left the cache")
	}
	cache.removeCertificate(current)
	cache.unsyncedCacheCertificate(r.cert)
	return nil
}

func (cfg *Config) publishRenewal(ctx context.Context, name string, r *managedRenewal) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return withStorageFolderLock(ctx, cfg.Storage, cfg.Logger, renewaljournal.Key, func() error {
		// Peers may have either the certificate that we had
		// in memory or a newer one that was in storage.
		return renewaljournal.Record(ctx, cfg.Storage, []string{r.old.hash, r.storedHash}, renewaljournal.Notice{
			Name: name, Issuer: r.cert.issuerKey, Hash: r.cert.hash,
		})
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
	// Never hold the cache lock during storage I/O.
	c.mu.RLock()
	managed := make([]Certificate, 0, len(c.cache))
	for _, cert := range c.cache {
		if cert.managed {
			managed = append(managed, cert)
		}
	}
	c.mu.RUnlock()
	// Get the storage from the current configs, since certificates can outlive
	// the config they were loaded with, whose storage may have been closed.
	// Use reflect.Value for identity since Storage values need not be comparable.
	stores := make(map[reflect.Value]map[string]Certificate)
	for _, cert := range managed {
		cfg, err := c.getConfig(cert)
		if err != nil {
			errs = append(errs, fmt.Errorf("getting config for %v: %w", cert.Names, err))
			continue
		}
		if cfg == nil || cfg.Storage == nil {
			continue
		}
		s := reflect.ValueOf(cfg.Storage)
		if stores[s] == nil {
			stores[s] = make(map[string]Certificate)
		}
		stores[s][cert.hash] = cert
	}
	for s, certs := range stores {
		j, err := renewaljournal.Read(ctx, s.Interface().(Storage))
		if err != nil {
			errs = append(errs, fmt.Errorf("reading renewal journal: %w", err))
			continue
		}
		for hash, n := range j {
			if ctx.Err() != nil {
				return errors.Join(append(errs, ctx.Err())...)
			}
			old, ok := certs[hash]
			if !ok || !slices.Contains(old.Names, n.Name) {
				continue
			}
			c.mu.RLock()
			_, ok = c.cache[hash]
			c.mu.RUnlock()
			if !ok {
				continue // replaced or evicted in the meantime
			}
			if err := c.applyRenewal(ctx, old, n); err != nil {
				errs = append(errs, fmt.Errorf("reloading forced renewal for %q: %w", n.Name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (c *Cache) applyRenewal(ctx context.Context, old Certificate, n renewaljournal.Notice) error {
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
		return r.install("")
	}
	return fmt.Errorf("renewal issuer %q is not configured", n.Issuer)
}

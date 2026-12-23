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
	"strings"
	"time"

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
// Other instances sharing storage aren't notified. They may keep serving
// the old certificate until they check its ACME Renewal Information (ARI)
// again, which is typically within hours, or until it's due for renewal
// if there's none. For urgent key rotations, restart the other instances.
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
	// without on-demand TLS, only check the name; otherwise, the DecisionFunc
	// is always needed, since LoadBeforeDecision is only about loading
	if err := cfg.checkOnDemandPermission(ctx, name, cfg.OnDemand == nil); err != nil {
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

// install replaces the old certificate in the cache. If that is gone,
// it replaces the managed certificate currently cached for name instead,
// since maintenance may have just swapped it for one that was renewed
// right before this renewal.
func (r *managedRenewal) install(name string) error {
	cache := r.cfg.certCache
	cache.mu.Lock()
	defer cache.mu.Unlock()
	current, ok := cache.cache[r.old.hash]
	if !ok {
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

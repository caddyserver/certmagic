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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
)

func TestNewCache(t *testing.T) {
	noop := func(Certificate) (*Config, error) { return new(Config), nil }
	c := NewCache(CacheOptions{GetConfigForCert: noop})
	defer c.Stop()

	c.optionsMu.RLock()
	defer c.optionsMu.RUnlock()

	if c.options.RenewCheckInterval != DefaultRenewCheckInterval {
		t.Errorf("Expected RenewCheckInterval to be set to default value, but it wasn't: %s", c.options.RenewCheckInterval)
	}
	if c.options.OCSPCheckInterval != DefaultOCSPCheckInterval {
		t.Errorf("Expected OCSPCheckInterval to be set to default value, but it wasn't: %s", c.options.OCSPCheckInterval)
	}
	if c.options.GetConfigForCert == nil {
		t.Error("Expected GetConfigForCert to be set, but it was nil")
	}
	if c.cache == nil {
		t.Error("Expected cache to be set, but it was nil")
	}
	if c.stopChan == nil {
		t.Error("Expected stopChan to be set, but it was nil")
	}
}

func TestSetOptionsAppliesCheckIntervals(t *testing.T) {
	const never = 1000 * time.Hour
	for _, tc := range []struct {
		name     string
		interval func(*CacheOptions) *time.Duration
	}{
		{"renewal", func(o *CacheOptions) *time.Duration { return &o.RenewCheckInterval }},
		{"OCSP", func(o *CacheOptions) *time.Duration { return &o.OCSPCheckInterval }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var checks atomic.Int32
				opts := CacheOptions{
					GetConfigForCert: func(Certificate) (*Config, error) {
						checks.Add(1)
						return nil, errors.New("not needed")
					},
					RenewCheckInterval: never,
					OCSPCheckInterval:  never,
					Logger:             zap.NewNop(),
				}
				c := NewCache(opts)
				defer c.Stop()
				c.cacheCertificate(Certificate{
					Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now().Add(never)}},
					Names:       []string{"example.com"},
					managed:     true,
					hash:        "test",
				})

				synctest.Wait() // maintenance is running

				*tc.interval(&opts) = 10 * time.Minute
				c.SetOptions(opts)
				time.Sleep(time.Hour + time.Second)
				if actual := checks.Swap(0); actual != 6 {
					t.Errorf("shorter interval: expected 6 checks, got %d", actual)
				}

				// setting the same options must not postpone the next check
				for range 60 {
					time.Sleep(time.Minute)
					c.SetOptions(opts)
				}
				if actual := checks.Swap(0); actual != 6 {
					t.Errorf("same interval: expected 6 checks, got %d", actual)
				}

				*tc.interval(&opts) = never
				c.SetOptions(opts)
				time.Sleep(time.Hour)
				if actual := checks.Load(); actual != 0 {
					t.Errorf("longer interval: expected no checks, got %d", actual)
				}
			})
		})
	}
}

func TestEarliestManagedExpiration(t *testing.T) {
	noop := func(Certificate) (*Config, error) { return new(Config), nil }
	c := NewCache(CacheOptions{GetConfigForCert: noop})
	defer c.Stop()

	check := func(want time.Time, wantOK bool) {
		t.Helper()
		got, ok := c.EarliestManagedExpiration()
		if ok != wantOK || !got.Equal(want) {
			t.Fatalf("EarliestManagedExpiration() = (%v, %v), want (%v, %v)", got, ok, want, wantOK)
		}
	}
	check(time.Time{}, false)

	now := time.Now().Truncate(time.Second)
	cert := func(hash string, managed bool, notAfter time.Time) Certificate {
		return Certificate{
			Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: notAfter}},
			Names:       []string{hash + ".example.test"},
			hash:        hash,
			managed:     managed,
		}
	}
	c.cacheCertificate(cert("unmanaged", false, now.Add(-48*time.Hour)))
	c.cacheCertificate(Certificate{hash: "no-leaf", managed: true})
	check(time.Time{}, false)

	later := cert("later", true, now.Add(72*time.Hour))
	sooner := cert("sooner", true, now.Add(24*time.Hour))
	c.cacheCertificate(later)
	c.cacheCertificate(sooner)
	check(expiresAt(sooner.Leaf), true)

	expired := cert("expired", true, now.Add(-time.Hour))
	c.cacheCertificate(expired)
	check(expiresAt(expired.Leaf), true)

	renewed := cert("renewed", true, now.Add(90*24*time.Hour))
	renewed.Names = expired.Names
	c.replaceCertificate(expired, renewed)
	check(expiresAt(sooner.Leaf), true)

	c.RemoveManaged([]SubjectIssuer{{Subject: sooner.Names[0]}})
	check(expiresAt(later.Leaf), true)
	c.Remove([]string{later.hash, renewed.hash})
	check(time.Time{}, false)
}

func TestEarliestManagedExpirationInvalidation(t *testing.T) {
	c := NewCache(CacheOptions{GetConfigForCert: func(Certificate) (*Config, error) { return new(Config), nil }})
	defer c.Stop()

	first := Certificate{hash: "first", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now()}}}
	tied := first
	tied.hash = "tied"
	later := Certificate{hash: "later", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: first.Leaf.NotAfter.Add(time.Hour)}}}
	c.cacheCertificate(first)
	c.cacheCertificate(tied)
	c.cacheCertificate(later)
	c.Remove([]string{later.hash})
	if c.expiryDirty {
		t.Fatal("removing a later certificate invalidated the minimum")
	}
	c.Remove([]string{first.hash})
	c.cacheCertificate(later)
	if !c.expiryDirty {
		t.Fatal("expected a deferred scan after removing the minimum")
	}
	for range 2 {
		if got, ok := c.EarliestManagedExpiration(); !ok || !got.Equal(expiresAt(tied.Leaf)) || c.expiryDirty {
			t.Fatalf("expected remaining tied expiration to be cached, got %v, %v", got, ok)
		}
	}
}

func TestEarliestManagedExpirationConcurrentEviction(t *testing.T) {
	c := NewCache(CacheOptions{Capacity: 1, GetConfigForCert: func(Certificate) (*Config, error) { return new(Config), nil }})
	defer c.Stop()
	a := Certificate{hash: "a", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now()}}}
	b := Certificate{hash: "b", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: a.Leaf.NotAfter.Add(time.Hour)}}}
	c.cacheCertificate(a)
	c.cacheCertificate(b)
	if got, ok := c.EarliestManagedExpiration(); !ok || !got.Equal(expiresAt(b.Leaf)) {
		t.Fatalf("expected expiration of b after evicting a, got %v, %v", got, ok)
	}

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 500 {
				got, ok := c.EarliestManagedExpiration()
				if !ok || (!got.Equal(expiresAt(a.Leaf)) && !got.Equal(expiresAt(b.Leaf))) {
					t.Errorf("unexpected expiration during eviction: %v, %v", got, ok)
					return
				}
			}
		})
	}
	for range 100 {
		c.cacheCertificate(a)
		c.cacheCertificate(b)
	}
	wg.Wait()
}

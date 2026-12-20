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
	"testing"
	"time"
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

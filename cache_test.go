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
	"sync"
	"testing"
	"time"
)

func TestNewManagerDefaults(t *testing.T) {
	m, err := New(Options{Storage: &FileStorage{Path: t.TempDir()}})
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	defer m.Close(t.Context())

	if m.renewCheckInterval != DefaultRenewCheckInterval {
		t.Errorf("renewCheckInterval = %s, want %s", m.renewCheckInterval, DefaultRenewCheckInterval)
	}
	if m.ocspCheckInterval != DefaultOCSPCheckInterval {
		t.Errorf("ocspCheckInterval = %s, want %s", m.ocspCheckInterval, DefaultOCSPCheckInterval)
	}
	if m.cache == nil {
		t.Error("expected cache to be initialized")
	}
	if m.challenges == nil {
		t.Error("expected challenges registry to be initialized")
	}
}

func TestEarliestManagedExpiration(t *testing.T) {
	m := newTestManager(t, Options{})

	check := func(want time.Time, wantOK bool) {
		t.Helper()
		got, ok := m.EarliestManagedExpiration()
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
	m.cacheCertificate(cert("unmanaged", false, now.Add(-48*time.Hour)))
	m.cacheCertificate(Certificate{hash: "no-leaf", managed: true})
	check(time.Time{}, false)

	later := cert("later", true, now.Add(72*time.Hour))
	sooner := cert("sooner", true, now.Add(24*time.Hour))
	m.cacheCertificate(later)
	m.cacheCertificate(sooner)
	check(expiresAt(sooner.Leaf), true)

	expired := cert("expired", true, now.Add(-time.Hour))
	m.cacheCertificate(expired)
	check(expiresAt(expired.Leaf), true)

	renewed := cert("renewed", true, now.Add(90*24*time.Hour))
	renewed.Names = expired.Names
	m.replaceCertificate(expired, renewed)
	check(expiresAt(sooner.Leaf), true)

	m.RemoveManaged([]SubjectIssuer{{Subject: sooner.Names[0]}})
	check(expiresAt(later.Leaf), true)
	m.Remove([]string{later.hash, renewed.hash})
	check(time.Time{}, false)
}

func TestEarliestManagedExpirationInvalidation(t *testing.T) {
	m := newTestManager(t, Options{})

	first := Certificate{hash: "first", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now()}}}
	tied := first
	tied.hash = "tied"
	later := Certificate{hash: "later", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: first.Leaf.NotAfter.Add(time.Hour)}}}
	m.cacheCertificate(first)
	m.cacheCertificate(tied)
	m.cacheCertificate(later)
	m.Remove([]string{later.hash})
	if m.expiryDirty {
		t.Fatal("removing a later certificate invalidated the minimum")
	}
	m.Remove([]string{first.hash})
	m.cacheCertificate(later)
	if !m.expiryDirty {
		t.Fatal("expected a deferred scan after removing the minimum")
	}
	for range 2 {
		if got, ok := m.EarliestManagedExpiration(); !ok || !got.Equal(expiresAt(tied.Leaf)) || m.expiryDirty {
			t.Fatalf("expected remaining tied expiration to be cached, got %v, %v", got, ok)
		}
	}
}

func TestEarliestManagedExpirationConcurrentEviction(t *testing.T) {
	m := newTestManager(t, Options{Capacity: 1})
	a := Certificate{hash: "a", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now()}}}
	b := Certificate{hash: "b", managed: true, Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: a.Leaf.NotAfter.Add(time.Hour)}}}
	m.cacheCertificate(a)
	m.cacheCertificate(b)
	if got, ok := m.EarliestManagedExpiration(); !ok || !got.Equal(expiresAt(b.Leaf)) {
		t.Fatalf("expected expiration of b after evicting a, got %v, %v", got, ok)
	}

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for range 500 {
				got, ok := m.EarliestManagedExpiration()
				if !ok || (!got.Equal(expiresAt(a.Leaf)) && !got.Equal(expiresAt(b.Leaf))) {
					t.Errorf("unexpected expiration during eviction: %v, %v", got, ok)
					return
				}
			}
		})
	}
	for range 100 {
		m.cacheCertificate(a)
		m.cacheCertificate(b)
	}
	wg.Wait()
}

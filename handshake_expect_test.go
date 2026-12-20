// Copyright 2015 Matthew Holt
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package certmagic

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestGetCertificateExpectsNamesBeforeManage is a regression test for
// the case the original #8431 fix did not cover: Caddy starts serving
// before it calls Manage, so a handshake can arrive before ManageAsync
// has registered any load to wait for. ExpectNames is called first
// (before starting the listeners), the handshake
// starts before any Manage call, and only then does ManageAsync run.
// The handshake must wait for that load and be served the certificate.
func TestGetCertificateExpectsNamesBeforeManage(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name       string
		managed    string // name passed to ExpectNames and ManageAsync
		serverName string // SNI sent by the client
	}{
		{name: "exact name", managed: "example.test", serverName: "example.test"},
		{name: "wildcard", managed: "*.example.test", serverName: "s1.example.test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			storage := &delayedLoadStorage{Storage: &FileStorage{Path: t.TempDir()}}
			cfg, am := managedLoadTestConfig(storage)

			// a previous run already issued and stored a valid cert
			res := testIssuedCertResource(t, am, tc.managed, time.Now().Add(-time.Hour))
			if err := cfg.saveCertResource(ctx, am, res); err != nil {
				t.Fatalf("storing cert resource: %v", err)
			}

			// storage reads become slow: the startup window
			const delay = 400 * time.Millisecond
			storage.delay.Store(int64(delay))

			// Caddy announces the names it is about to manage before
			// it starts serving; no load has started yet
			cfg.ExpectNames([]string{tc.managed})

			// a handshake arrives and must block on the announcement,
			// before any Manage call is made
			hello := &tls.ClientHelloInfo{ServerName: tc.serverName, Conn: testConn{}}
			type result struct {
				cert *tls.Certificate
				err  error
			}
			resultChan := make(chan result, 1)
			start := time.Now()
			go func() {
				cert, err := cfg.GetCertificate(hello)
				resultChan <- result{cert, err}
			}()

			// give the handshake time to reach the wait; it must still
			// be waiting, not failed, even though Manage has not run
			time.Sleep(75 * time.Millisecond)
			select {
			case res := <-resultChan:
				t.Fatalf("handshake finished before Manage was called: cert=%v err=%v", res.cert, res.err)
			default:
			}

			// only now does certificate management begin, as in
			// Caddy's automatic HTTPS phase 2; it must adopt the
			// announcement the handshake is waiting on
			if err := cfg.ManageAsync(ctx, []string{tc.managed}); err != nil {
				t.Fatalf("ManageAsync: %v", err)
			}

			select {
			case res := <-resultChan:
				elapsed := time.Since(start)
				if res.err != nil {
					t.Fatalf("expected handshake waiting on an expected name to succeed once Manage loaded the cert, got: %v", res.err)
				}
				if res.cert == nil || res.cert.Leaf == nil {
					t.Fatalf("expected a certificate, got: %v", res.cert)
				}
				if elapsed < delay {
					t.Errorf("expected handshake to wait for the managed load (at least %v), but it returned after %v", delay, elapsed)
				}
			case <-time.After(15 * time.Second):
				t.Fatal("handshake did not finish after ManageAsync loaded the certificate")
			}
		})
	}
}

// Both candidates are pending when the handshake starts. The first
// usable certificate must unblock it, regardless of which one loads.
func TestManagedLoadFirstMatch(t *testing.T) {
	const name, wildcard = "s1.example.test", "*.example.test"
	for _, tc := range []struct {
		name, success, failed string
	}{
		{"exact first", name, ""},
		{"wildcard first", wildcard, ""},
		{"failed exact then wildcard", wildcard, name},
		{"failed wildcard then exact", name, wildcard},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, issuer := managedLoadTestConfig(nil)
				res := testIssuedCertResource(t, issuer, tc.success, time.Now().Add(-time.Hour))
				cert, err := makeCertificate(res.CertificatePEM, res.PrivateKeyPEM)
				if err != nil {
					t.Fatal(err)
				}
				cfg.ExpectNames([]string{name, wildcard})
				if tc.failed != "" {
					time.AfterFunc(500*time.Millisecond, cfg.beginManagedLoad(tc.failed))
				}
				start := time.Now()
				go func() {
					time.Sleep(time.Second)
					end := cfg.beginManagedLoad(tc.success)
					cfg.certCache.cacheCertificate(cert)
					end()
				}()
				got, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: name, Conn: testConn{}})
				if err != nil || got == nil || got.Leaf == nil || !got.Leaf.Equal(cert.Leaf) {
					t.Fatalf("expected %s certificate, got error %v", tc.success, err)
				}
				if elapsed := time.Since(start); elapsed != time.Second {
					t.Fatalf("waited %v for %s", elapsed, tc.success)
				}
			})
		})
	}
}

func TestManagedLoadSingleBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const name = "s1.example.test"
		cfg, _ := managedLoadTestConfig(nil)
		end := cfg.beginManagedLoad(name)
		endWildcard := cfg.beginManagedLoad("*.example.test")
		defer endWildcard()
		// The exact lookup fails halfway through the budget.
		time.AfterFunc(managedLoadWaitTimeout/2, end)
		start := time.Now()
		_, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: name, Conn: testConn{}})
		if err == nil || !strings.Contains(err.Error(), "no certificate available") {
			t.Fatalf("unexpected error: %v", err)
		}
		if elapsed := time.Since(start); elapsed != managedLoadWaitTimeout {
			t.Fatalf("waited %v, want one budget", elapsed)
		}
	})
}

func TestManagedLoadCancellation(t *testing.T) {
	cfg, _ := managedLoadTestConfig(nil)
	const name = "s1.example.test"
	end := cfg.beginManagedLoad(name)
	defer end()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := cfg.getCertDuringHandshake(ctx, &tls.ClientHelloInfo{ServerName: name, Conn: testConn{}}, true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context cancellation", err)
	}
}

func TestManagedLoadOverlappingLoads(t *testing.T) {
	cfg, _ := managedLoadTestConfig(nil)
	const name = "example.test"
	end1 := cfg.beginManagedLoad(name)
	end2 := cfg.beginManagedLoad(name)
	done, _ := cfg.certCache.managedLoadChans(name)
	end1()
	end1()
	select {
	case <-done:
		t.Fatal("first completion released both loads")
	default:
	}
	end2()
	select {
	case <-done:
	default:
		t.Fatal("last completion did not release waiters")
	}
}

func TestExpectNamesExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, _ := managedLoadTestConfig(nil)
		const stale, active = "stale.test", "active.test"
		cfg.ExpectNames([]string{stale, active})
		old, _ := cfg.certCache.managedLoadChans(stale)
		before, _ := cfg.certCache.managedLoadChans(active)
		cfg.ExpectNames([]string{active})
		end := cfg.beginManagedLoad(active)
		time.Sleep(managedLoadWaitTimeout)
		synctest.Wait()
		select {
		case <-old:
		default:
			t.Fatal("abandoned announcement did not release waiters")
		}
		if ch, _ := cfg.certCache.managedLoadChans(stale); ch != nil {
			t.Fatal("abandoned announcement retained")
		}
		if ch, _ := cfg.certCache.managedLoadChans(active); ch == nil || ch != before {
			t.Fatal("active load was removed or replaced")
		}
		end()
		select {
		case <-before:
		default:
			t.Fatal("adopted announcement did not release waiters")
		}
	})
}

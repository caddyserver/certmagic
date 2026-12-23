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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/caddyserver/certmagic/internal/filedescriptor"
	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"
)

type cleanupContextKey struct{}

type cleanupContextSolver struct {
	t         *testing.T
	wantValue string
	cleanedUp bool
}

func (*cleanupContextSolver) Present(context.Context, acme.Challenge) error { return nil }

func (s *cleanupContextSolver) CleanUp(ctx context.Context, _ acme.Challenge) error {
	s.cleanedUp = true
	if err := ctx.Err(); err != nil {
		s.t.Fatalf("cleanup context is canceled: %v", err)
	}
	if got := ctx.Value(cleanupContextKey{}); got != s.wantValue {
		s.t.Fatalf("cleanup context value = %v, want %q", got, s.wantValue)
	}
	return nil
}

func TestSolverWrapperCleanUpUsesUncanceledContext(t *testing.T) {
	const contextValue = "cleanup-value"

	solver := &cleanupContextSolver{t: t, wantValue: contextValue}
	wrapper := solverWrapper{Solver: solver}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), cleanupContextKey{}, contextValue))
	cancel()

	if err := wrapper.CleanUp(ctx, acme.Challenge{}); err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	if !solver.cleanedUp {
		t.Fatal("expected wrapped solver cleanup to run")
	}
}

func Test_challengeKey(t *testing.T) {
	type args struct {
		chal acme.Challenge
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "ok/dns-dns",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeDNS01,
					Identifier: acme.Identifier{
						Type:  "dns",
						Value: "*.example.com",
					},
				},
			},
			want: "*.example.com",
		},
		{
			name: "ok/http-dns",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeHTTP01,
					Identifier: acme.Identifier{
						Type:  "dns",
						Value: "*.example.com",
					},
				},
			},
			want: "*.example.com",
		},
		{
			name: "ok/tls-dns",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeTLSALPN01,
					Identifier: acme.Identifier{
						Type:  "dns",
						Value: "*.example.com",
					},
				},
			},
			want: "*.example.com",
		},
		{
			name: "ok/http-ipv4",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeHTTP01,
					Identifier: acme.Identifier{
						Type:  "ip",
						Value: "127.0.0.1",
					},
				},
			},
			want: "127.0.0.1",
		},
		{
			name: "ok/http-ipv6",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeHTTP01,
					Identifier: acme.Identifier{
						Type:  "ip",
						Value: "2001:db8::1",
					},
				},
			},
			want: "2001:db8::1",
		},
		{
			name: "ok/tls-ipv4",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeTLSALPN01,
					Identifier: acme.Identifier{
						Type:  "ip",
						Value: "127.0.0.1",
					},
				},
			},
			want: "1.0.0.127.in-addr.arpa",
		},
		{
			name: "ok/tls-ipv6",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeTLSALPN01,
					Identifier: acme.Identifier{
						Type:  "ip",
						Value: "2001:db8::1",
					},
				},
			},
			want: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		},
		{
			name: "fail/tls-ipv4",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeTLSALPN01,
					Identifier: acme.Identifier{
						Type:  "ip",
						Value: "127.0.0.1000",
					},
				},
			},
			want: "127.0.0.1000", // reversing this fails; default to identifier value
		},
		{
			name: "fail/tls-ipv6",
			args: args{
				chal: acme.Challenge{
					Type: acme.ChallengeTypeTLSALPN01,
					Identifier: acme.Identifier{
						Type:  "ip",
						Value: "2001:db8::10000",
					},
				},
			},
			want: "2001:db8::10000", // reversing this fails; default to identifier value
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := challengeKey(tt.args.chal); got != tt.want {
				t.Errorf("challengeKey() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDNSManagerCleanUpRecordPreservesProviderData(t *testing.T) {
	provider := &providerDataDeleteProvider{t: t}
	manager := DNSManager{
		DNSProvider:        provider,
		PropagationTimeout: time.Second,
	}

	err := manager.cleanUpRecord(context.Background(), zoneRecord{
		zone: "example.com.",
		record: libdns.TXT{
			Name: "_acme-challenge",
			Text: "token",
			TTL:  time.Minute,
			ProviderData: map[string]string{
				"id": "123",
			},
		},
	})
	if err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}
	if !provider.deleted {
		t.Fatal("expected DeleteRecords to be called")
	}
}

type providerDataDeleteProvider struct {
	t       *testing.T
	deleted bool
}

func (p *providerDataDeleteProvider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	return records, nil
}

func (p *providerDataDeleteProvider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.deleted = true
	if zone != "example.com." {
		p.t.Fatalf("expected zone example.com., got %q", zone)
	}
	if len(records) != 1 {
		p.t.Fatalf("expected 1 record, got %d", len(records))
	}
	txt, ok := records[0].(libdns.TXT)
	if !ok {
		p.t.Fatalf("expected libdns.TXT with provider data, got %T", records[0])
	}
	pd, ok := txt.ProviderData.(map[string]string)
	if !ok {
		p.t.Fatalf("expected ProviderData map, got %T", txt.ProviderData)
	}
	if pd["id"] != "123" {
		p.t.Fatalf("expected provider ID 123, got %q", pd["id"])
	}
	return records, nil
}

func TestGetACMEChallenge_IPv6Brackets(t *testing.T) {
	// Store a challenge under a bare IPv6 identifier (as CertMagic does internally).
	bare := "::1"
	activeChallengesMu.Lock()
	activeChallenges[bare] = Challenge{}
	activeChallengesMu.Unlock()
	defer func() {
		activeChallengesMu.Lock()
		delete(activeChallenges, bare)
		activeChallengesMu.Unlock()
	}()

	// Lookup with bracketed IPv6 (as received from Go's HTTP server via r.Host).
	if _, ok := GetACMEChallenge("[::1]"); !ok {
		t.Error("GetACMEChallenge(\"[::1]\") should find challenge stored under \"::1\"")
	}
	// Lookup with bare IPv6 should still work.
	if _, ok := GetACMEChallenge("::1"); !ok {
		t.Error("GetACMEChallenge(\"::1\") should find challenge stored under \"::1\"")
	}
}

func TestTryListen(t *testing.T) {
	// Make sure that a regular TCP address still works.
	regularLn, err := robustTryListen("127.0.0.1:8080")
	if err != nil {
		t.Fatalf("robustTryListen with regular address: %v", err)
	}
	regularLn.Close()

	// The rest of the tests only make sense on Unix-like systems
	if !filedescriptor.IsUnix {
		t.Skip("file descriptor tests only work on Unix-like systems")
	}

	// Create a new file descriptor containing a TCP listening socket
	fdLn, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer fdLn.Close()

	// Get the pseudo-address of the file descriptor.
	fd, err := fdLn.(*net.TCPListener).File()
	if err != nil {
		t.Fatalf("TCPListener.File: %v", err)
	}
	correctName := "fd/" + strconv.FormatUint(uint64(fd.Fd()), 10)

	// Make sure that we can listen on the file descriptor.
	correctLn, err := robustTryListen(correctName)
	if err != nil {
		t.Fatalf("robustTryListen: %v", err)
	}
	correctLn.Close()

	// Make sure that it still works when we add a port number.
	correctLn, err = robustTryListen(correctName + ":80")
	if err != nil {
		t.Fatalf("robustTryListen with port: %v", err)
	}
	correctLn.Close()

	// Make up a fake file descriptor that shouldn't exist.
	fakeName := "fd/123456"
	_, err = robustTryListen(fakeName)
	if err == nil {
		t.Fatalf("robustTryListen(%q) should have failed", fakeName)
	}
}

// Skip the local listeners so the peer must solve the challenge from storage.
type noopChallengeSolver struct{}

func (noopChallengeSolver) Present(context.Context, acme.Challenge) error { return nil }
func (noopChallengeSolver) CleanUp(context.Context, acme.Challenge) error { return nil }

func TestDistributedChallengeRetry(t *testing.T) {
	const domain = "retry.example.test"
	const staging = "https://staging.example.test/directory"

	for _, typ := range []string{acme.ChallengeTypeHTTP01, acme.ChallengeTypeTLSALPN01} {
		t.Run(typ, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			cfg := &Config{Storage: &FileStorage{Path: dir}}
			issuer := NewACMEIssuer(cfg, ACMEIssuer{CA: dummyCA, TestCA: staging})
			peer := &Config{Storage: &FileStorage{Path: dir}}
			reader := NewACMEIssuer(peer, ACMEIssuer{CA: dummyCA})
			peer.Issuers = []Issuer{reader}

			// An initial attempt, staging retry, and return to production
			// should all be solvable by a peer that only knows the primary CA.
			for i, directory := range []string{dummyCA, staging, dummyCA} {
				client, err := issuer.newACMEClient(directory == staging)
				if err != nil {
					t.Fatal(err)
				}
				if client.Directory != directory {
					t.Fatalf("got directory %q, want %q", client.Directory, directory)
				}
				// Bypass solverWrapper, which would make the token available in
				// process memory and mask a mismatch in the storage keys.
				solver := client.ChallengeSolvers[typ].(solverWrapper).Solver.(distributedSolver)
				solver.solver = noopChallengeSolver{}
				chal := acme.Challenge{
					Type:             typ,
					Identifier:       acme.Identifier{Type: "dns", Value: domain},
					Token:            "token" + strconv.Itoa(i),
					KeyAuthorization: "authorization" + strconv.Itoa(i),
				}
				if err := solver.Present(ctx, chal); err != nil {
					t.Fatal(err)
				}
				switch typ {
				case acme.ChallengeTypeHTTP01:
					req := httptest.NewRequest("GET", "http://"+domain+chal.HTTP01ResourcePath(), nil)
					rec := httptest.NewRecorder()
					if !reader.HandleHTTPChallenge(rec, req) || rec.Body.String() != chal.KeyAuthorization {
						t.Fatalf("HTTP challenge for %s: got %q, want %q", directory, rec.Body.String(), chal.KeyAuthorization)
					}
				case acme.ChallengeTypeTLSALPN01:
					cert, distributed, err := peer.getTLSALPNChallengeCert(&tls.ClientHelloInfo{ServerName: domain})
					if err != nil || !distributed || cert == nil {
						t.Fatalf("TLS-ALPN challenge for %s: distributed=%v, err=%v", directory, distributed, err)
					}
				}
				if err := solver.CleanUp(ctx, chal); err != nil {
					t.Fatal(err)
				}
				if _, _, err := peer.getACMEChallengeInfo(ctx, domain, true); !errors.Is(err, errNoACMEChallengeInfo) {
					t.Fatalf("lookup after cleanup: got %v, want no active challenge", err)
				}
			}
		})
	}
}

func TestTLSALPNKeySource(t *testing.T) {
	const domain = "alpn-keysource.example.test"
	ctx := t.Context()
	storage := &FileStorage{Path: t.TempDir()}

	// Local helper respects custom key source.
	chal := acme.Challenge{
		Type:             acme.ChallengeTypeTLSALPN01,
		Identifier:       acme.Identifier{Type: "dns", Value: domain},
		Token:            "tok",
		KeyAuthorization: "tok.thumb",
	}
	localCert, err := makeTLSALPNChallengeCert(chal, StandardKeyGenerator{KeyType: P521})
	if err != nil {
		t.Fatalf("makeTLSALPNChallengeCert: %v", err)
	}
	if pub, ok := localCert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P521() {
		t.Fatalf("local TLS-ALPN cert key = %T, want ECDSA P-521", localCert.Leaf.PublicKey)
	}

	// Distributed peer lookup also uses the configured issuer's TLSALPNKeySource.
	peerCfg := &Config{Storage: storage, Logger: defaultTestLogger}
	peerIssuer := NewACMEIssuer(peerCfg, ACMEIssuer{
		CA:               dummyCA,
		TLSALPNKeySource: StandardKeyGenerator{KeyType: P521},
	})
	peerCfg.Issuers = []Issuer{peerIssuer}

	ds := distributedSolver{
		storage:                storage,
		storageKeyIssuerPrefix: storageKeyACMECAPrefix(peerIssuer.IssuerKey()),
		solver:                 noopChallengeSolver{},
	}
	if err := ds.Present(ctx, chal); err != nil {
		t.Fatal(err)
	}
	defer ds.CleanUp(ctx, chal)

	distCert, distributed, err := peerCfg.getTLSALPNChallengeCert(&tls.ClientHelloInfo{ServerName: domain})
	if err != nil || !distributed {
		t.Fatalf("getTLSALPNChallengeCert: distributed=%v err=%v", distributed, err)
	}
	if pub, ok := distCert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P521() {
		t.Fatalf("distributed TLS-ALPN cert key = %T, want ECDSA P-521", distCert.Leaf.PublicKey)
	}
}

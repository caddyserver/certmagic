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

	"github.com/caddyserver/certmagic/internal/filedescriptor"
	"github.com/mholt/acmez/v3/acme"
)

type cleanupContextKey struct{}

type cleanupContextSolver struct {
	t         *testing.T
	wantValue string
	cleanedUp bool
	gotAcct   acme.Account
	payloaded bool
}

func (s *cleanupContextSolver) Present(ctx context.Context, _ acme.Challenge) error {
	s.gotAcct, _ = ACMEAccountFromContext(ctx)
	return nil
}

func (s *cleanupContextSolver) Payload(ctx context.Context, _ acme.Challenge) (any, error) {
	s.payloaded = true
	return map[string]string{"ancestorDomain": "example.com"}, nil
}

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

func TestSolverWrapperForwardsPayloaderAccountAndUncanceledCleanUp(t *testing.T) {
	const contextValue = "cleanup-value"
	reg := NewChallengeRegistry()
	acct := acme.Account{Location: "https://ca.example/acct/99"}

	solver := &cleanupContextSolver{t: t, wantValue: contextValue}
	wrapper := solverWrapper{solver: solver, registry: reg, account: acct}

	chal := acme.Challenge{
		Type:       acme.ChallengeTypeDNSPersist01,
		Identifier: acme.Identifier{Type: "dns", Value: "sub.example.com"},
	}

	if err := wrapper.Present(context.Background(), chal); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if solver.gotAcct.Location != acct.Location {
		t.Fatalf("got account %q in Present, want %q", solver.gotAcct.Location, acct.Location)
	}
	if _, ok := reg.Get("sub.example.com"); !ok {
		t.Fatal("expected active challenge in ChallengeRegistry")
	}

	payload, err := wrapper.Payload(context.Background(), chal)
	if err != nil || !solver.payloaded || payload == nil {
		t.Fatalf("Payload forwarded = (%v, %v, %v)", payload, solver.payloaded, err)
	}

	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), cleanupContextKey{}, contextValue))
	cancel()
	if err := wrapper.CleanUp(ctx, chal); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if !solver.cleanedUp {
		t.Fatal("expected wrapped solver CleanUp to run")
	}
	if _, ok := reg.Get("sub.example.com"); ok {
		t.Fatal("expected active challenge removed after CleanUp")
	}
}

func TestChallengeKeyAndReverseIP(t *testing.T) {
	tests := []struct {
		name string
		chal acme.Challenge
		want string
	}{
		{
			name: "dns-dns",
			chal: acme.Challenge{Type: acme.ChallengeTypeDNS01, Identifier: acme.Identifier{Type: "dns", Value: "*.example.com"}},
			want: "*.example.com",
		},
		{
			name: "http-dns",
			chal: acme.Challenge{Type: acme.ChallengeTypeHTTP01, Identifier: acme.Identifier{Type: "dns", Value: "*.example.com"}},
			want: "*.example.com",
		},
		{
			name: "tls-dns",
			chal: acme.Challenge{Type: acme.ChallengeTypeTLSALPN01, Identifier: acme.Identifier{Type: "dns", Value: "*.example.com"}},
			want: "*.example.com",
		},
		{
			name: "http-ipv4",
			chal: acme.Challenge{Type: acme.ChallengeTypeHTTP01, Identifier: acme.Identifier{Type: "ip", Value: "127.0.0.1"}},
			want: "127.0.0.1",
		},
		{
			name: "http-ipv6",
			chal: acme.Challenge{Type: acme.ChallengeTypeHTTP01, Identifier: acme.Identifier{Type: "ip", Value: "2001:db8::1"}},
			want: "2001:db8::1",
		},
		{
			name: "tls-ipv4",
			chal: acme.Challenge{Type: acme.ChallengeTypeTLSALPN01, Identifier: acme.Identifier{Type: "ip", Value: "127.0.0.1"}},
			want: "1.0.0.127.in-addr.arpa",
		},
		{
			name: "tls-ipv6",
			chal: acme.Challenge{Type: acme.ChallengeTypeTLSALPN01, Identifier: acme.Identifier{Type: "ip", Value: "2001:db8::1"}},
			want: "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
		},
		{
			name: "invalid-ipv4",
			chal: acme.Challenge{Type: acme.ChallengeTypeTLSALPN01, Identifier: acme.Identifier{Type: "ip", Value: "127.0.0.1000"}},
			want: "127.0.0.1000",
		},
		{
			name: "invalid-ipv6",
			chal: acme.Challenge{Type: acme.ChallengeTypeTLSALPN01, Identifier: acme.Identifier{Type: "ip", Value: "2001:db8::10000"}},
			want: "2001:db8::10000",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := challengeKey(tt.chal); got != tt.want {
				t.Errorf("challengeKey() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestChallengeRegistryIPv6Brackets(t *testing.T) {
	reg := NewChallengeRegistry()
	reg.Set("::1", Challenge{})
	if _, ok := reg.Get("[::1]"); !ok {
		t.Error(`Get("[::1]") should find challenge stored under "::1"`)
	}
	if _, ok := reg.Get("::1"); !ok {
		t.Error(`Get("::1") should find challenge stored under "::1"`)
	}
}

func TestTryListen(t *testing.T) {
	regularLn, err := robustTryListen("127.0.0.1:0", defaultTestLogger)
	if err != nil {
		t.Fatalf("robustTryListen with regular address: %v", err)
	}
	regularLn.Close()

	if !filedescriptor.IsUnix {
		t.Skip("file descriptor tests only work on Unix-like systems")
	}

	fdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer fdLn.Close()

	fd, err := fdLn.(*net.TCPListener).File()
	if err != nil {
		t.Fatalf("TCPListener.File: %v", err)
	}
	defer fd.Close()

	correctName := "fd/" + strconv.FormatUint(uint64(fd.Fd()), 10)
	correctLn, err := robustTryListen(correctName, defaultTestLogger)
	if err != nil {
		t.Fatalf("robustTryListen: %v", err)
	}
	correctLn.Close()

	correctLn, err = robustTryListen(correctName+":80", defaultTestLogger)
	if err != nil {
		t.Fatalf("robustTryListen with port: %v", err)
	}
	correctLn.Close()

	if _, err := robustTryListen("fd/123456", defaultTestLogger); err == nil {
		t.Fatal("robustTryListen(fd/123456) should have failed")
	}
}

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
			issuer := &ACMEIssuer{CA: dummyCA, TestCA: staging}
			env := testEnv(&FileStorage{Path: dir})

			reader := &ACMEIssuer{CA: dummyCA}
			peerPolicy := Policy{Issuers: []Issuer{reader}}
			peerMgr := newTestManager(t, Options{
				Storage: &FileStorage{Path: dir},
				Policy:  peerPolicy,
			})

			for i, directory := range []string{dummyCA, staging, dummyCA} {
				client, err := issuer.newACMEClient(env, directory == staging, acme.Account{})
				if err != nil {
					t.Fatal(err)
				}
				if client.Directory != directory {
					t.Fatalf("got directory %q, want %q", client.Directory, directory)
				}
				// Bypass solverWrapper to verify storage-backed distributed solving.
				solver := client.ChallengeSolvers[typ].(solverWrapper).solver.(distributedSolver)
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
					if !peerMgr.HandleHTTPChallenge(rec, req) || rec.Body.String() != chal.KeyAuthorization {
						t.Fatalf("HTTP challenge for %s: got %q, want %q", directory, rec.Body.String(), chal.KeyAuthorization)
					}
				case acme.ChallengeTypeTLSALPN01:
					cert, distributed, err := peerMgr.getTLSALPNChallengeCert(ctx, &tls.ClientHelloInfo{ServerName: domain})
					if err != nil || !distributed || cert == nil {
						t.Fatalf("TLS-ALPN challenge for %s: distributed=%v, err=%v", directory, distributed, err)
					}
				}
				if err := solver.CleanUp(ctx, chal); err != nil {
					t.Fatal(err)
				}
				if _, _, err := peerMgr.getDistributedChallengeInfo(ctx, &peerPolicy, domain); !errors.Is(err, errNoACMEChallengeInfo) {
					t.Fatalf("lookup after cleanup: got %v, want no active challenge", err)
				}
			}
		})
	}
}

func TestTLSALPNKeySourceDirectAndWrapped(t *testing.T) {
	const domain = "alpn-keysource.example.test"
	ctx := t.Context()
	storage := &FileStorage{Path: t.TempDir()}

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

	// Verify wrapped issuer (Caddy caddytls.ACMEIssuer pattern) works for
	// distributed TLSALPNKeySource via IssuerUnwrapper / IssuerAs!
	baseIssuer := &ACMEIssuer{
		CA: dummyCA,
		Challenges: ACMEChallengeConfig{
			TLSALPNKeySource: StandardKeyGenerator{KeyType: P521},
		},
	}
	wrappedIssuer := &ariWrappedIssuer{Issuer: baseIssuer}
	peerMgr := newTestManager(t, Options{
		Storage: storage,
		Policy:  Policy{Issuers: []Issuer{wrappedIssuer}},
	})

	ds := distributedSolver{
		storage:                storage,
		storageKeyIssuerPrefix: storageKeyACMECAPrefix(baseIssuer.IssuerKey()),
		solver:                 noopChallengeSolver{},
	}
	if err := ds.Present(ctx, chal); err != nil {
		t.Fatal(err)
	}
	defer ds.CleanUp(ctx, chal)

	distCert, distributed, err := peerMgr.getTLSALPNChallengeCert(ctx, &tls.ClientHelloInfo{ServerName: domain})
	if err != nil || !distributed {
		t.Fatalf("getTLSALPNChallengeCert: distributed=%v err=%v", distributed, err)
	}
	if pub, ok := distCert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P521() {
		t.Fatalf("distributed TLS-ALPN cert key = %T, want ECDSA P-521 (unwrapped through wrapper!)", distCert.Leaf.PublicKey)
	}
}

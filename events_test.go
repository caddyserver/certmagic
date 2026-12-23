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
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestShouldEmit(t *testing.T) {
	noop := func(context.Context, Event) error { return nil }
	mgr := newTestManager(t, Options{})

	for _, tc := range []struct {
		name    string
		policy  Policy
		expects bool
	}{
		{
			name:    "no handler at all",
			policy:  Policy{},
			expects: false,
		},
		{
			name:    "handler, no filter",
			policy:  Policy{OnEvent: noop},
			expects: true,
		},
		{
			name:    "handler says subscribed",
			policy:  Policy{OnEvent: noop, ShouldEmit: func(EventKind) bool { return true }},
			expects: true,
		},
		{
			name:    "handler says unsubscribed",
			policy:  Policy{OnEvent: noop, ShouldEmit: func(EventKind) bool { return false }},
			expects: false,
		},
		{
			name:    "no handler outweighs filter",
			policy:  Policy{ShouldEmit: func(EventKind) bool { return true }},
			expects: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mgr.shouldEmit(&tc.policy, EventTLSGetCertificate); got != tc.expects {
				t.Errorf("shouldEmit() = %v, want %v", got, tc.expects)
			}
		})
	}
}

func TestShouldEmitReceivesEventKind(t *testing.T) {
	var asked []EventKind
	mgr := newTestManager(t, Options{})
	p := &Policy{
		OnEvent:    func(context.Context, Event) error { return nil },
		ShouldEmit: func(kind EventKind) bool { asked = append(asked, kind); return false },
	}

	mgr.shouldEmit(p, EventCertObtained)
	mgr.shouldEmit(p, EventTLSGetCertificate)

	if len(asked) != 2 || asked[0] != EventCertObtained || asked[1] != EventTLSGetCertificate {
		t.Errorf("ShouldEmit was asked about %v", asked)
	}
}

func testCertificate(tb testing.TB) tls.Certificate {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		tb.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type testConn struct{ net.Conn }

func (testConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 51234} }
func (testConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 443} }

func testClientHello() *tls.ClientHelloInfo {
	return &tls.ClientHelloInfo{
		ServerName:        "example.com",
		CipherSuites:      []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_AES_128_GCM_SHA256},
		SupportedCurves:   []tls.CurveID{tls.CurveP256, tls.X25519},
		SupportedPoints:   []uint8{0},
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
		Conn:              testConn{},
	}
}

func handshakeManager(tb testing.TB, onEvent EventHandler, shouldEmit func(EventKind) bool) *Manager {
	tb.Helper()
	mgr, err := New(Options{
		Storage:            &FileStorage{Path: tb.TempDir()},
		Logger:             defaultTestLogger,
		DisableMaintenance: true,
		Policy: Policy{
			OnEvent:    onEvent,
			ShouldEmit: shouldEmit,
			OCSP:       OCSPConfig{DisableStapling: true},
		},
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = mgr.Close(context.Background()) })
	if _, err := mgr.AddUnmanaged(context.Background(), testCertificate(tb), UnmanagedOptions{}); err != nil {
		tb.Fatal(err)
	}
	return mgr
}

func TestGetCertificateSkipsUnobservedEvent(t *testing.T) {
	var emitted []EventKind
	record := func(_ context.Context, evt Event) error {
		emitted = append(emitted, evt.Kind)
		return nil
	}

	t.Run("subscribed", func(t *testing.T) {
		mgr := handshakeManager(t, record, func(EventKind) bool { return true })
		emitted = nil
		if _, err := mgr.GetCertificate(testClientHello()); err != nil {
			t.Fatal(err)
		}
		if len(emitted) != 1 || emitted[0] != EventTLSGetCertificate {
			t.Errorf("emitted %v, want [%s]", emitted, EventTLSGetCertificate)
		}
	})

	t.Run("not subscribed", func(t *testing.T) {
		mgr := handshakeManager(t, record, func(EventKind) bool { return false })
		emitted = nil
		if _, err := mgr.GetCertificate(testClientHello()); err != nil {
			t.Fatal(err)
		}
		if len(emitted) != 0 {
			t.Errorf("emitted %v, want nothing", emitted)
		}
	})

	t.Run("no filter", func(t *testing.T) {
		mgr := handshakeManager(t, record, nil)
		emitted = nil
		if _, err := mgr.GetCertificate(testClientHello()); err != nil {
			t.Fatal(err)
		}
		if len(emitted) != 1 {
			t.Errorf("emitted %v, want [%s]", emitted, EventTLSGetCertificate)
		}
	})
}

func TestGetCertificateHonorsEventAbort(t *testing.T) {
	abort := errors.New("nope")
	mgr := handshakeManager(t,
		func(context.Context, Event) error { return abort },
		func(EventKind) bool { return true })

	if _, err := mgr.GetCertificate(testClientHello()); !errors.Is(err, abort) {
		t.Errorf("got error %v, want it to wrap %v", err, abort)
	}
}

func BenchmarkGetCertificateEventSubscribed(b *testing.B) {
	mgr := handshakeManager(b,
		func(context.Context, Event) error { return nil },
		func(EventKind) bool { return true })
	benchmarkGetCertificate(b, mgr)
}

func BenchmarkGetCertificateEventUnsubscribed(b *testing.B) {
	mgr := handshakeManager(b,
		func(context.Context, Event) error { return nil },
		func(EventKind) bool { return false })
	benchmarkGetCertificate(b, mgr)
}

func benchmarkGetCertificate(b *testing.B, mgr *Manager) {
	b.Helper()
	hello := testClientHello()
	if _, err := mgr.GetCertificate(hello); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := mgr.GetCertificate(hello); err != nil {
			b.Fatal(err)
		}
	}
}

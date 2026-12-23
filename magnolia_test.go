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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

const magnoliaName = "certmagic.example.com"

func magnoliaFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/magnolia/" + name + ".pem")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestMagnoliaCertificates exercises real Magnolia experimental standalone and
// landmark-relative Merkle Tree Certificates (with a test-only ML-DSA-44 key
// substituted) through CertMagic parsing, MTC detection, validation, and pinned
// TLS 1.3 presentation.
func TestMagnoliaCertificates(t *testing.T) {
	keyPEM := magnoliaFixture(t, "key")
	for _, name := range []string{"standalone", "landmark"} {
		t.Run(name, func(t *testing.T) {
			properties, chain := pem.Decode(magnoliaFixture(t, name))
			if properties == nil || properties.Type != "CERTIFICATE PROPERTIES" {
				t.Fatal("missing certificate properties")
			}
			checkMagnoliaCertificate(t, t.Context(), chain, keyPEM)
		})
	}
}

func checkMagnoliaCertificate(t *testing.T, ctx context.Context, chain, keyPEM []byte) {
	t.Helper()
	loaded, err := makeCertificate(chain, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.IsMTC() {
		t.Fatal("expected IsMTC() == true for Magnolia MTC")
	}

	// Verify id-alg-mtcProof (draft-ietf-plants-merkle-tree-certs-09).
	var alg pkix.AlgorithmIdentifier
	rest, err := asn1.Unmarshal(loaded.Leaf.RawSignatureAlgorithm, &alg)
	if err != nil || len(rest) != 0 || !alg.Algorithm.Equal(idAlgMTCProof) {
		t.Fatalf("expected an MTC proof (id-alg-mtcProof), got signature algorithm %x", loaded.Leaf.RawSignatureAlgorithm)
	}

	if err := validateCertificateChainPEM(chain, keyPEM, nil); err != nil {
		t.Fatalf("validateCertificateChainPEM: %v", err)
	}

	testMagnoliaHandshake(t, ctx, loaded, magnoliaName)
}

// Pin just the issued leaf in a private pool. This checks TLS 1.3 presentation
// and proof of key possession, not MTC trust or TAI negotiation.
func testMagnoliaHandshake(t *testing.T, ctx context.Context, loaded Certificate, name string) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(loaded.Leaf)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	server := tls.Server(a, &tls.Config{Certificates: []tls.Certificate{loaded.Certificate}})
	client := tls.Client(b, &tls.Config{
		Time:       func() time.Time { return loaded.Leaf.NotBefore.Add(time.Hour) },
		ServerName: name,
		RootCAs:    roots,
		MinVersion: tls.VersionTLS13,
	})
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestMagnoliaLandmarkEndToEnd runs a loopback ACME mock serving Magnolia's
// application/pem-certificate-chain-with-properties responses and deferred
// acme-optional-alternate landmark endpoint (HTTP 202 with Retry-After -> HTTP
// 200), verifying ACMEIssuer.FetchAlternateChain, Manager.pollOptionalAlternates,
// storage persistence/reload, TrustAnchorIDs, and TAI-safe selection end to end.
func TestMagnoliaLandmarkEndToEnd(t *testing.T) {
	standalone := magnoliaFixture(t, "standalone")
	landmark := magnoliaFixture(t, "landmark")
	keyPEM := magnoliaFixture(t, "key")

	const (
		wantStandaloneTAI = "84854c868d1f02"
		wantLandmarkTAI   = "84854c868d1f0201011b"
	)

	var polls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"newNonce":"http://%s/nonce","newAccount":"http://%s/account","newOrder":"http://%s/order"}`, r.Host, r.Host, r.Host)
		case "/nonce":
			w.Header().Set("Replay-Nonce", "bm9uY2U")
		case "/account":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", "http://"+r.Host+"/account/1")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"valid"}`))
		case "/cert":
			w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
			w.Header().Set("Link", `</landmark>;rel="acme-optional-alternate"`)
			_, _ = w.Write(standalone)
		case "/landmark":
			if polls.Add(1) == 1 {
				w.Header().Set("Retry-After", "3285")
				w.WriteHeader(http.StatusAccepted)
				return
			}
			w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
			_, _ = w.Write(landmark)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	storage := &FileStorage{Path: t.TempDir()}
	acmeIss := &ACMEIssuer{
		CA: srv.URL + "/directory",
		Account: ACMEAccountConfig{
			Key:    acctKey,
			Agreed: true,
		},
		HTTPClient: srv.Client(),
	}

	var altEvents atomic.Int32
	policy := &Policy{
		Storage: storage,
		Issuers: []Issuer{acmeIss},
		OnEvent: func(_ context.Context, ev Event) error {
			if ev.Kind == EventAlternateFetched {
				altEvents.Add(1)
			}
			return nil
		},
	}

	mgr, err := New(Options{
		Storage:            storage,
		Policy:             *policy,
		RenewCheckInterval: time.Hour,
		OCSPCheckInterval:  time.Hour,
		Logger:             slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close(t.Context())

	ctx := t.Context()
	env := mgr.issuerEnvFor(policy)

	// 1. Download initial standalone MTC via acmez and verify TrustAnchorID + OptionalAlternates.
	client, err := acmeIss.newBasicACMEClient(env)
	if err != nil {
		t.Fatal(err)
	}
	account := acme.Account{PrivateKey: acctKey, Location: srv.URL + "/account/1"}
	chains, err := client.GetCertificateChain(ctx, account, srv.URL+"/cert")
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 || len(chains[0].OptionalAlternates) != 1 || polls.Load() != 0 {
		t.Fatalf("expected 1 standalone chain + 1 optional alternate without eager polling; got chains=%d polls=%d", len(chains), polls.Load())
	}
	first := chains[0]
	if got := hex.EncodeToString(first.TrustAnchorID); got != wantStandaloneTAI || len(first.TrustAnchorGroups) == 0 {
		t.Fatalf("standalone TAI = %s (groups=%d), want %s", got, len(first.TrustAnchorGroups), wantStandaloneTAI)
	}

	// Save the standalone MTC with its pending optional alternate into storage
	// and load it into Manager, just like Manager.obtainCertWithLock does.
	issKey := acmeIss.IssuerKey()
	issued := &IssuedCertificate{
		Chain: CertificateChain{
			ChainPEM:          first.ChainPEM,
			URL:               first.URL,
			TrustAnchorID:     first.TrustAnchorID,
			TrustAnchorGroups: first.TrustAnchorGroups,
		},
		OptionalAlternates: first.OptionalAlternates,
		Metadata:           first,
	}
	log := slog.New(slog.DiscardHandler)
	certRes := buildCertificateResource([]string{magnoliaName}, issued, keyPEM, issKey, "", log)
	if err := mgr.saveCertResource(ctx, policy, issKey, certRes); err != nil {
		t.Fatalf("saveCertResource: %v", err)
	}
	spec := mgr.specsForPolicy(ctx, policy)[0]
	cached, err := mgr.cacheManagedSpec(ctx, policy, spec, magnoliaName)
	if err != nil {
		t.Fatalf("cacheManagedSpec: %v", err)
	}
	if !cached.IsMTC() || len(cached.pendingAlternates) != 1 {
		t.Fatalf("cached cert IsMTC=%v pending=%d, want true, 1", cached.IsMTC(), len(cached.pendingAlternates))
	}

	// 2. First poll gets HTTP 202 with Retry-After: 3285s -> stays pending with future NextPoll.
	if err := mgr.pollOptionalAlternates(ctx, policy, spec, cached, log); err != nil {
		t.Fatalf("first pollOptionalAlternates: %v", err)
	}
	if polls.Load() != 1 {
		t.Fatalf("polls = %d, want 1", polls.Load())
	}
	afterPending := mgr.MatchingCertificates(magnoliaName)[0]
	if len(afterPending.pendingAlternates) != 1 || !afterPending.pendingAlternates[0].NextPoll.After(time.Now().Add(30*time.Minute)) {
		t.Fatalf("expected Retry-After to defer NextPoll; got %+v", afterPending.pendingAlternates)
	}
	if len(afterPending.alternates) != 0 {
		t.Fatalf("expected 0 alternates after HTTP 202, got %d", len(afterPending.alternates))
	}

	// Verify FetchAlternateChain returns *acme.CertificatePendingError directly when polled against a 202.
	polls.Store(0)
	if _, err := acmeIss.FetchAlternateChain(ctx, env, cached, first.OptionalAlternates[0]); err == nil {
		t.Fatal("expected *acme.CertificatePendingError on HTTP 202")
	} else {
		var pendingErr *acme.CertificatePendingError
		if !errors.As(err, &pendingErr) || pendingErr.RetryAfter.IsZero() {
			t.Fatalf("expected *acme.CertificatePendingError with RetryAfter, got %v", err)
		}
	}

	// 3. Simulate NextPoll elapsing; second poll fetches the landmark-relative MTC!
	afterPending.pendingAlternates[0].NextPoll = time.Now().Add(-time.Second)
	if err := mgr.pollOptionalAlternates(ctx, policy, spec, afterPending, log); err != nil {
		t.Fatalf("second pollOptionalAlternates: %v", err)
	}
	if altEvents.Load() != 1 {
		t.Fatalf("EventAlternateFetched count = %d, want 1", altEvents.Load())
	}

	updated := mgr.MatchingCertificates(magnoliaName)[0]
	if len(updated.pendingAlternates) != 0 {
		t.Fatalf("expected 0 pending alternates after fetch, got %d", len(updated.pendingAlternates))
	}
	if len(updated.alternates) != 1 {
		t.Fatalf("expected 1 loaded landmark alternate, got %d", len(updated.alternates))
	}
	alt := updated.alternates[0]
	if bytes.Equal(first.ChainPEM, alt.chain.ChainPEM) {
		t.Fatal("expected landmark chain PEM to differ from standalone chain PEM")
	}
	if got := hex.EncodeToString(alt.chain.TrustAnchorID); got != wantLandmarkTAI || len(alt.chain.TrustAnchorGroups) == 0 {
		t.Fatalf("landmark TAI = %s (groups=%d), want %s", got, len(alt.chain.TrustAnchorGroups), wantLandmarkTAI)
	}

	// Verify both chains complete pinned TLS 1.3 handshakes.
	checkMagnoliaCertificate(t, ctx, first.ChainPEM, keyPEM)
	checkMagnoliaCertificate(t, ctx, alt.chain.ChainPEM, keyPEM)

	// 4. Verify TrustAnchorIDs returns both binary IDs.
	tais := mgr.TrustAnchorIDs(magnoliaName)
	var taiHex []string
	for _, id := range tais {
		taiHex = append(taiHex, hex.EncodeToString(id))
	}
	if !slices.Contains(taiHex, wantStandaloneTAI) || !slices.Contains(taiHex, wantLandmarkTAI) {
		t.Fatalf("TrustAnchorIDs = %v, want both %s and %s", taiHex, wantStandaloneTAI, wantLandmarkTAI)
	}

	// 5. Reload from storage into a brand-new Manager and verify both chains + TAIs survive restart.
	mgr2, err := New(Options{
		Storage:            storage,
		Policy:             *policy,
		RenewCheckInterval: time.Hour,
		OCSPCheckInterval:  time.Hour,
		Logger:             log,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mgr2.Close(ctx)

	reloaded, err := mgr2.CacheManagedCertificate(ctx, magnoliaName)
	if err != nil {
		t.Fatalf("CacheManagedCertificate on cold Manager: %v", err)
	}
	if len(reloaded.alternates) != 1 || hex.EncodeToString(reloaded.alternates[0].chain.TrustAnchorID) != wantLandmarkTAI {
		t.Fatalf("cold reload lost landmark alternate: %+v", reloaded.alternates)
	}

	// 6. Verify TAI-safe selection:
	//    - With a classical P-384 fallback cached alongside the Magnolia MTC,
	//      a non-TAI client MUST receive the classical P-384 cert.
	//    - When TAI matches both, DefaultCertificateSelector prefers the smaller
	//      landmark-relative MTC over standalone and preserves its TrustAnchorID.
	classicalCert := makeClassicalP384CertForMagnoliaTest(t, magnoliaName)
	classicalHello := &tls.ClientHelloInfo{
		ServerName:        magnoliaName,
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.MLDSA44},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
	}

	selClassical, err := DefaultCertificateSelector(classicalHello, []Certificate{reloaded, classicalCert})
	if err != nil {
		t.Fatalf("DefaultCertificateSelector (non-TAI): %v", err)
	}
	if selClassical.IsMTC() {
		t.Fatal("non-TAI client must not receive Magnolia MTC when classical fallback exists")
	}

	origTAI := clientSupportsTrustAnchor
	t.Cleanup(func() { clientSupportsTrustAnchor = origTAI })
	clientSupportsTrustAnchor = func(_ *tls.ClientHelloInfo, tai []byte, _ [][]byte) bool {
		h := hex.EncodeToString(tai)
		return h == wantStandaloneTAI || h == wantLandmarkTAI
	}

	// Evaluate standalone vs landmark directly (same validity window, so
	// landmark's +500 always beats standalone's +400 regardless of wall clock).
	selMTC, err := DefaultCertificateSelector(classicalHello, []Certificate{reloaded})
	if err != nil {
		t.Fatalf("DefaultCertificateSelector (TAI-capable): %v", err)
	}
	if got := hex.EncodeToString(selMTC.TrustAnchorID()); got != wantLandmarkTAI {
		t.Fatalf("expected TAI-capable client to prefer landmark MTC (%s), got %s", wantLandmarkTAI, got)
	}
}

func makeClassicalP384CertForMagnoliaTest(t *testing.T, name string) Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		DNSNames:     []string{name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM, err := PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := makeCertificate(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

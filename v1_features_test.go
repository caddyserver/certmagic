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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

func TestPQCPreferredDualCertAndOptionalAlternatePolling(t *testing.T) {
	const domain = "pq.example.test"
	standaloneTAI := []byte{0x2b, 0x06, 0x01, 0x01}
	landmarkTAI := []byte{0x2b, 0x06, 0x01, 0x02}

	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Mock Dual CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var orderProfiles []string
	var orderSerial int64 = 10
	certsByPath := make(map[string][]byte)
	landmarkReady := atomic.Bool{}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := srv.URL
		w.Header().Set("Replay-Nonce", "test-nonce")

		var payload []byte
		if r.Method == http.MethodPost {
			var jws struct{ Payload string }
			if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			payload, _ = base64.RawURLEncoding.DecodeString(jws.Payload)
		}

		switch r.URL.Path {
		case "/directory":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"newNonce":   base + "/nonce",
				"newAccount": base + "/new-account",
				"newOrder":   base + "/new-order",
				"meta": map[string]any{
					"profiles": map[string]string{
						"classic":       "Standard X.509 certificate",
						"mtcshortlived": "Short-lived Merkle Tree Certificate",
					},
				},
			})
		case "/nonce":
			w.WriteHeader(http.StatusOK)
		case "/new-account":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", base+"/acct/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "valid"})
		case "/new-order":
			var req struct {
				Profile string `json:"profile"`
			}
			_ = json.Unmarshal(payload, &req)
			mu.Lock()
			orderProfiles = append(orderProfiles, req.Profile)
			id := len(orderProfiles)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", fmt.Sprintf("%s/order/%d", base, id))
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":         "ready",
				"authorizations": []string{},
				"finalize":       fmt.Sprintf("%s/finalize/%d/%s", base, id, req.Profile),
			})
		default:
			if strings.HasPrefix(r.URL.Path, "/finalize/") {
				parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/finalize/"), "/")
				id := parts[0]
				profile := ""
				if len(parts) > 1 {
					profile = parts[1]
				}
				var req struct{ CSR string }
				_ = json.Unmarshal(payload, &req)
				csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
				csr, err := x509.ParseCertificateRequest(csrDER)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}

				mu.Lock()
				orderSerial++
				serial := orderSerial
				mu.Unlock()

				leafTmpl := &x509.Certificate{
					SerialNumber: big.NewInt(serial),
					DNSNames:     csr.DNSNames,
					NotBefore:    time.Now().Add(-time.Minute),
					NotAfter:     time.Now().Add(6 * 24 * time.Hour),
					KeyUsage:     x509.KeyUsageDigitalSignature,
					ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
				leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

				certPath := "/cert/" + id
				mu.Lock()
				if profile == "mtcshortlived" {
					// application/pem-certificate-chain-with-properties format
					// (draft-ietf-tls-trust-anchor-ids §7): leading CERTIFICATE PROPERTIES
					// PEM block followed by CERTIFICATE PEM blocks.
					certsByPath[certPath] = append(encodeCertPropertiesPEM(standaloneTAI), leafPEM...)

					// Also prepare a distinct landmark-relative MTC chain for the optional alternate!
					leafTmpl.SerialNumber = big.NewInt(serial + 1000)
					altDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
					altPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: altDER})
					certsByPath["/alt/"+id] = append(encodeCertPropertiesPEM(landmarkTAI), altPEM...)
				} else {
					certsByPath[certPath] = leafPEM
				}
				mu.Unlock()

				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"status":      "valid",
					"certificate": base + certPath,
				})
				return
			}
			if strings.HasPrefix(r.URL.Path, "/cert/") {
				id := strings.TrimPrefix(r.URL.Path, "/cert/")
				mu.Lock()
				body := certsByPath[r.URL.Path]
				_, hasAlt := certsByPath["/alt/"+id]
				mu.Unlock()
				if hasAlt {
					w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
					w.Header().Add("Link", fmt.Sprintf("<%s/alt/%s>; rel=\"acme-optional-alternate\"", base, id))
				} else {
					w.Header().Set("Content-Type", "application/pem-certificate-chain")
				}
				_, _ = w.Write(body)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/alt/") {
				if !landmarkReady.Load() {
					w.Header().Set("Retry-After", "60")
					w.WriteHeader(http.StatusAccepted)
					return
				}
				mu.Lock()
				body := certsByPath[r.URL.Path]
				mu.Unlock()
				w.Header().Set("Content-Type", "application/pem-certificate-chain-with-properties")
				_, _ = w.Write(body)
				return
			}
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var altEvents []Event
	var evtMu sync.Mutex

	mgr := newTestManager(t, Options{
		Policy: Policy{
			PQC: PQCPreferred,
			Issuers: []Issuer{
				&ACMEIssuer{
					CA: srv.URL + "/directory",
					Account: ACMEAccountConfig{
						Email:  "pqc@example.test",
						Agreed: true,
					},
				},
			},
			OCSP: OCSPConfig{DisableStapling: true},
			OnEvent: func(_ context.Context, evt Event) error {
				if evt.Kind == EventAlternateFetched {
					evtMu.Lock()
					altEvents = append(altEvents, evt)
					evtMu.Unlock()
				}
				return nil
			},
		},
	})

	ctx := t.Context()
	if err := mgr.Manage(ctx, []string{domain}); err != nil {
		t.Fatalf("Manage(PQCPreferred): %v", err)
	}

	// Verify BOTH classical P-384 and MTC ML-DSA-44 certs were obtained and cached!
	certs := mgr.MatchingCertificates(domain)
	if len(certs) != 2 {
		t.Fatalf("expected 2 cached certificates (classical + MTC), got %d", len(certs))
	}
	var classicCert, mtcCert *Certificate
	for i := range certs {
		if certs[i].SpecID() == "mtc" {
			mtcCert = &certs[i]
		} else {
			classicCert = &certs[i]
		}
	}
	if classicCert == nil || mtcCert == nil {
		t.Fatalf("expected both primary and mtc slots, got %+v", certs)
	}
	if ec, ok := classicCert.Leaf.PublicKey.(*ecdsa.PublicKey); !ok || ec.Curve != elliptic.P384() {
		t.Fatalf("classical cert key = %T, want ECDSA P-384", classicCert.Leaf.PublicKey)
	}
	if pq, ok := mtcCert.Leaf.PublicKey.(*mldsa.PublicKey); !ok || pq.Parameters() != mldsa.MLDSA44() {
		t.Fatalf("MTC cert key = %T, want ML-DSA-44", mtcCert.Leaf.PublicKey)
	}
	if !mtcCert.IsMTC() || !bytes.Equal(mtcCert.TrustAnchorID(), standaloneTAI) {
		t.Fatalf("expected MTC cert with TrustAnchorID %x, got isMTC=%v tai=%x", standaloneTAI, mtcCert.IsMTC(), mtcCert.TrustAnchorID())
	}

	// Verify TrustAnchorIDs helper advertises the standalone TAI.
	tais := mgr.TrustAnchorIDs(domain)
	if len(tais) != 1 || !bytes.Equal(tais[0], standaloneTAI) {
		t.Fatalf("TrustAnchorIDs = %x, want [%x]", tais, standaloneTAI)
	}

	// Verify non-TAI client ALWAYS receives the classical P-384 cert (never MTC!).
	nonTAIHello := &tls.ClientHelloInfo{
		ServerName:        domain,
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.MLDSA44},
	}
	chosen, err := DefaultCertificateSelector(nonTAIHello, certs)
	if err != nil {
		t.Fatal(err)
	}
	if chosen.Hash() != classicCert.Hash() {
		t.Fatalf("non-TAI client got cert %s (isMTC=%v), want classical cert %s", chosen.Hash(), chosen.IsMTC(), classicCert.Hash())
	}

	// Step 1 of OptionalAlternates polling: server returns HTTP 202 Retry-After.
	if err := mgr.RenewManagedCertificates(ctx); err != nil {
		t.Fatalf("RenewManagedCertificates (HTTP 202): %v", err)
	}
	certsAfter202 := mgr.MatchingCertificates(domain)
	for _, c := range certsAfter202 {
		if c.SpecID() == "mtc" && len(c.Alternates()) != 0 {
			t.Fatalf("expected 0 alternates while HTTP 202 pending, got %d", len(c.Alternates()))
		}
	}

	// Step 2: advance NextPoll and flip server to HTTP 200 -> landmark-relative MTC lands!
	landmarkReady.Store(true)
	mgr.cacheMu.Lock()
	if cur, ok := mgr.cache[mtcCert.Hash()]; ok {
		for i := range cur.pendingAlternates {
			cur.pendingAlternates[i].NextPoll = time.Now().Add(-time.Second)
		}
		mgr.cache[mtcCert.Hash()] = cur
	}
	mgr.cacheMu.Unlock()

	if err := mgr.RenewManagedCertificates(ctx); err != nil {
		t.Fatalf("RenewManagedCertificates (HTTP 200): %v", err)
	}

	certsAfter200 := mgr.MatchingCertificates(domain)
	var updatedMTC *Certificate
	for i := range certsAfter200 {
		if certsAfter200[i].SpecID() == "mtc" {
			updatedMTC = &certsAfter200[i]
		}
	}
	if updatedMTC == nil || len(updatedMTC.Alternates()) != 1 {
		t.Fatalf("expected 1 loaded alternate chain on MTC cert, got %d", len(updatedMTC.Alternates()))
	}
	if !updatedMTC.Alternates()[0].Signatureless || !bytes.Equal(updatedMTC.Alternates()[0].TrustAnchorID, landmarkTAI) {
		t.Fatalf("unexpected alternate metadata: %+v", updatedMTC.Alternates()[0])
	}

	// EventAlternateFetched must have been emitted.
	evtMu.Lock()
	if len(altEvents) != 1 || !bytes.Equal(altEvents[0].TrustAnchorID, landmarkTAI) {
		t.Errorf("altEvents = %+v, want 1 EventAlternateFetched with landmarkTAI", altEvents)
	}
	evtMu.Unlock()

	// TrustAnchorIDs now advertises BOTH standalone and landmark TAIs.
	tais = mgr.TrustAnchorIDs(domain)
	if len(tais) != 2 {
		t.Fatalf("TrustAnchorIDs after alternate fetch = %d, want 2", len(tais))
	}

	// When a client advertises matching TAIs, DefaultCertificateSelector MUST
	// prefer the signatureless landmark-relative MTC over both standalone MTC and classical!
	origTAIHook := clientSupportsTrustAnchor
	t.Cleanup(func() { clientSupportsTrustAnchor = origTAIHook })
	clientSupportsTrustAnchor = func(_ *tls.ClientHelloInfo, tai []byte, _ [][]byte) bool {
		return bytes.Equal(tai, standaloneTAI) || bytes.Equal(tai, landmarkTAI)
	}

	selectedTAI, err := DefaultCertificateSelector(nonTAIHello, certsAfter200)
	if err != nil {
		t.Fatal(err)
	}
	// The signatureless alternate has serial = standaloneSerial + 1000.
	if selectedTAI.Leaf.SerialNumber.Cmp(updatedMTC.Leaf.SerialNumber) <= 0 {
		t.Fatalf("expected TAI-capable client to receive signatureless landmark-relative alternate (higher serial), got serial %v vs standalone %v",
			selectedTAI.Leaf.SerialNumber, updatedMTC.Leaf.SerialNumber)
	}
}

func TestDefaultCertificateSelectorRanking(t *testing.T) {
	now := time.Now()
	makeCertWithKey := func(t *testing.T, kt KeyType, tai []byte, sigless bool) Certificate {
		t.Helper()
		key, err := (StandardKeyGenerator{KeyType: kt}).GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		keyPEM, err := PEMEncodePrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		signer, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			DNSNames:     []string{"rank.example"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.(crypto.Signer).Public(), signer)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		c, err := makeCertificate(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		c.trustAnchorID = tai
		c.signatureless = sigless
		if len(tai) > 0 {
			c.isMTC = true
		}
		return c
	}

	cP256 := makeCertWithKey(t, P256, nil, false)
	cP384 := makeCertWithKey(t, P384, nil, false)
	cMLDSA := makeCertWithKey(t, MLDSA44, nil, false)
	cMTC := makeCertWithKey(t, MLDSA44, []byte{1, 2, 3}, false)

	// Client supporting P-256 and P-384 (not ML-DSA): prefers P-384 over P-256 even when P-256 is first!
	classicalHello := &tls.ClientHelloInfo{
		ServerName:        "rank.example",
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384},
	}
	got, err := DefaultCertificateSelector(classicalHello, []Certificate{cP256, cP384, cMLDSA, cMTC})
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash() != cP384.Hash() {
		t.Fatalf("classical client got %s, want P-384 %s", got.Hash(), cP384.Hash())
	}

	// Client supporting ML-DSA-44 + P-384 (without TAI): prefers pure ML-DSA X.509 over P-384, and ignores MTC!
	pqHello := &tls.ClientHelloInfo{
		ServerName:        "rank.example",
		SupportedVersions: []uint16{tls.VersionTLS13},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.MLDSA44},
	}
	got, err = DefaultCertificateSelector(pqHello, []Certificate{cP256, cP384, cMTC, cMLDSA})
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash() != cMLDSA.Hash() {
		t.Fatalf("PQ non-TAI client got %s, want pure ML-DSA %s", got.Hash(), cMLDSA.Hash())
	}
}

func TestAdditionalCertsDualKeySameIssuer(t *testing.T) {
	const domain = "dual.example"
	issuer := &fakeIssuer{key: "shared-ca"}
	mgr := newTestManager(t, Options{
		Policy: Policy{
			KeyType: P384,
			Issuers: []Issuer{issuer},
			AdditionalCerts: []CertSpec{
				{ID: "rsa", KeyType: RSA2048},
			},
			OCSP: OCSPConfig{DisableStapling: true},
		},
	})

	if err := mgr.Manage(t.Context(), []string{domain}); err != nil {
		t.Fatalf("Manage dual certs: %v", err)
	}
	certs := mgr.MatchingCertificates(domain)
	if len(certs) != 2 {
		t.Fatalf("expected 2 certs (P384 + RSA2048), got %d", len(certs))
	}
	var gotP384, gotRSA bool
	for _, c := range certs {
		switch k := c.Leaf.PublicKey.(type) {
		case *ecdsa.PublicKey:
			if k.Curve == elliptic.P384() {
				gotP384 = true
			}
		case *rsa.PublicKey:
			if k.N.BitLen() == 2048 {
				gotRSA = true
			}
		}
	}
	if !gotP384 || !gotRSA {
		t.Fatalf("expected both P-384 and RSA-2048 cached, gotP384=%v gotRSA=%v", gotP384, gotRSA)
	}
}

func TestCaddyHotReloadPerPolicyStorageSyncUnmanagedAndCloseLocks(t *testing.T) {
	ctx := t.Context()
	defaultStore := &FileStorage{Path: t.TempDir()}
	tenantStore := &FileStorage{Path: t.TempDir()}

	issuer := &fakeIssuer{key: "ca"}
	policyA := &Policy{Issuers: []Issuer{issuer}, OCSP: OCSPConfig{DisableStapling: true}}
	policyB := &Policy{Issuers: []Issuer{issuer}, Storage: tenantStore, OCSP: OCSPConfig{DisableStapling: true}}

	mgr, err := New(Options{
		Storage:            defaultStore,
		DisableMaintenance: true,
		Logger:             defaultTestLogger,
		PolicyForSubject: func(_ context.Context, subj string) (*Policy, error) {
			if subj == "tenant.example" {
				return policyB, nil
			}
			return policyA, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := mgr.Manage(ctx, []string{"default.example", "tenant.example"}); err != nil {
		t.Fatalf("Manage: %v", err)
	}
	if !defaultStore.Exists(ctx, StorageKeys.SiteCert(issuer.key, "default.example")) {
		t.Error("default.example not stored in defaultStore")
	}
	if !tenantStore.Exists(ctx, StorageKeys.SiteCert(issuer.key, "tenant.example")) {
		t.Error("tenant.example not stored in per-policy tenantStore")
	}
	if defaultStore.Exists(ctx, StorageKeys.SiteCert(issuer.key, "tenant.example")) {
		t.Error("tenant.example leaked into defaultStore")
	}

	// Test SyncUnmanaged atomic scoped reconciliation across reloads.
	cert1 := testCertificate(t)
	cert2 := testCertificate(t)
	hashes1, err := mgr.SyncUnmanaged(ctx, "caddy-file-loader", []tls.Certificate{cert1}, []string{"v1"})
	if err != nil || len(hashes1) != 1 {
		t.Fatalf("SyncUnmanaged v1: hashes=%v err=%v", hashes1, err)
	}
	hashes2, err := mgr.SyncUnmanaged(ctx, "caddy-file-loader", []tls.Certificate{cert2}, []string{"v2"})
	if err != nil || len(hashes2) != 1 {
		t.Fatalf("SyncUnmanaged v2: hashes=%v err=%v", hashes2, err)
	}
	matched := mgr.MatchingCertificates("example.com")
	if len(matched) != 1 || matched[0].Hash() != hashes2[0] || !matched[0].HasTag("v2") {
		t.Fatalf("expected only v2 unmanaged cert after SyncUnmanaged, got %+v", matched)
	}

	// Acquire locks on BOTH defaultStore and tenantStore via mgr.locks, then verify
	// Manager.Close releases both locks cleanly!
	if err := mgr.locks.acquire(ctx, defaultStore, "lock-default"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.locks.acquire(ctx, tenantStore, "lock-tenant"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Both locks must now be immediately acquirable again.
	for name, st := range map[string]*FileStorage{"lock-default": defaultStore, "lock-tenant": tenantStore} {
		ok, err := st.TryLock(ctx, name)
		if err != nil || !ok {
			t.Fatalf("lock %q was not released by Manager.Close: ok=%v err=%v", name, ok, err)
		}
		_ = st.Unlock(ctx, name)
	}
}

func TestSharedChallengeRegistryAcrossTwoManagers(t *testing.T) {
	shared := NewChallengeRegistry()

	// Manager A (e.g., Caddy caddytls owning ports 80/443).
	mgrA := newTestManager(t, Options{Challenges: shared})
	// Manager B (e.g., Caddy admin.go running a separate cert manager).
	mgrB := newTestManager(t, Options{Challenges: shared})

	chal := acme.Challenge{
		Type:             acme.ChallengeTypeHTTP01,
		Identifier:       acme.Identifier{Type: "dns", Value: "admin.example.test"},
		Token:            "abc123",
		KeyAuthorization: "abc123.thumbprint",
	}
	// Manager B initiates a challenge.
	mgrB.Challenges().Set("admin.example.test", Challenge{Challenge: chal})
	defer mgrB.Challenges().Delete("admin.example.test")

	// Manager A's HTTPChallengeHandler answers it seamlessly!
	req := httptest.NewRequest(http.MethodGet, "http://admin.example.test/.well-known/acme-challenge/abc123", nil)
	rw := httptest.NewRecorder()
	if !mgrA.HandleHTTPChallenge(rw, req) || rw.Body.String() != chal.KeyAuthorization {
		t.Fatalf("Manager A failed to answer Manager B's HTTP-01 challenge: body=%q", rw.Body.String())
	}

	// Non-matching token passes through untouched (reverse-proxied backend HTTP-01).
	backendReq := httptest.NewRequest(http.MethodGet, "http://backend.example.test/.well-known/acme-challenge/other", nil)
	backendRW := httptest.NewRecorder()
	if mgrA.HandleHTTPChallenge(backendRW, backendReq) {
		t.Fatal("Manager A intercepted unrelated backend HTTP-01 challenge")
	}
}

func TestGetClientCertificateLiveRotation(t *testing.T) {
	const id = "admin-client.example"
	mgr, _, issuer := newRenewalTest(t, id)

	getClientCert := mgr.GetClientCertificate(id)
	c1, err := getClientCert(&tls.CertificateRequestInfo{
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP256AndSHA256},
	})
	if err != nil || c1 == nil || c1.Leaf == nil {
		t.Fatalf("initial GetClientCertificate: cert=%v err=%v", c1, err)
	}

	renewed, err := mgr.Renew(t.Context(), id, WithLiveCache(), WithRotateKey())
	if err != nil {
		t.Fatalf("Renew(WithLiveCache, WithRotateKey): %v", err)
	}
	if issuer.calls != 2 {
		t.Fatalf("expected 2 issuances, got %d", issuer.calls)
	}

	c2, err := getClientCert(&tls.CertificateRequestInfo{
		SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.ECDSAWithP256AndSHA256},
	})
	if err != nil || c2 == nil || c2.Leaf == nil {
		t.Fatalf("rotated GetClientCertificate: cert=%v err=%v", c2, err)
	}
	if c1.Leaf.Equal(c2.Leaf) || !c2.Leaf.Equal(renewed.Leaf) {
		t.Fatal("GetClientCertificate did not serve the rotated certificate")
	}
	if bytes.Equal(c1.Leaf.RawSubjectPublicKeyInfo, c2.Leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("expected rotated client certificate to have a new public key")
	}
}

type cyclicWrapper struct{ Issuer }

func (c *cyclicWrapper) Unwrap() Issuer { return c }

func TestIssuerAsUnwrapChain(t *testing.T) {
	base := &ACMEIssuer{
		CA: dummyCA,
		Challenges: ACMEChallengeConfig{
			TLSALPNKeySource: StandardKeyGenerator{KeyType: P521},
		},
	}
	wrapped := &ariWrappedIssuer{Issuer: &ariWrappedIssuer{Issuer: base}}

	if _, ok := IssuerAs[PreChecker](wrapped); !ok {
		t.Error("IssuerAs[PreChecker] failed through nested wrappers")
	}
	if _, ok := IssuerAs[Revoker](wrapped); !ok {
		t.Error("IssuerAs[Revoker] failed through nested wrappers")
	}
	if _, ok := IssuerAs[RenewalInfoGetter](wrapped); !ok {
		t.Error("IssuerAs[RenewalInfoGetter] failed through nested wrappers")
	}
	if _, ok := IssuerAs[AlternateChainFetcher](wrapped); !ok {
		t.Error("IssuerAs[AlternateChainFetcher] failed through nested wrappers")
	}
	if _, ok := IssuerAs[HTTPChallengeHandler](wrapped); !ok {
		t.Error("IssuerAs[HTTPChallengeHandler] failed through nested wrappers")
	}
	if p, ok := IssuerAs[TLSALPNKeySourceProvider](wrapped); !ok || p.TLSALPNKeySource() != base.Challenges.TLSALPNKeySource {
		t.Error("IssuerAs[TLSALPNKeySourceProvider] failed through nested wrappers")
	}
	if _, ok := IssuerAs[MTCCompanionProvider](wrapped); !ok {
		t.Error("IssuerAs[MTCCompanionProvider] failed through nested wrappers")
	}

	// Self-wrapping cycle must terminate cleanly without infinite loop.
	cyc := &cyclicWrapper{}
	if _, ok := IssuerAs[Revoker](cyc); ok {
		t.Error("expected false for cyclic wrapper")
	}
}

// encodeCertPropertiesPEM encodes a TLS CertificatePropertyList PEM block
// containing property type 0 (trust_anchor_id) per draft-ietf-tls-trust-anchor-ids §7.
func encodeCertPropertiesPEM(trustAnchorID []byte) []byte {
	// Property entry: uint16 type (0) + uint16 len + trustAnchorID.
	entryLen := 2 + 2 + len(trustAnchorID)
	raw := make([]byte, 2+entryLen)
	binary.BigEndian.PutUint16(raw[0:2], uint16(entryLen))
	binary.BigEndian.PutUint16(raw[2:4], 0)
	binary.BigEndian.PutUint16(raw[4:6], uint16(len(trustAnchorID)))
	copy(raw[6:], trustAnchorID)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE PROPERTIES",
		Bytes: raw,
	})
}

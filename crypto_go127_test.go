//go:build go1.27

package certmagic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

func TestMLDSAKeyGenEncodeDecodeAndMatches(t *testing.T) {
	cases := []struct {
		kt     KeyType
		params mldsa.Parameters
	}{
		{MLDSA44, mldsa.MLDSA44()},
		{MLDSA65, mldsa.MLDSA65()},
		{MLDSA87, mldsa.MLDSA87()},
	}

	keys := make(map[KeyType]*mldsa.PrivateKey, len(cases))
	for _, tc := range cases {
		t.Run(string(tc.kt), func(t *testing.T) {
			priv, err := (StandardKeyGenerator{KeyType: tc.kt}).GenerateKey()
			if err != nil {
				t.Fatalf("GenerateKey(%s): %v", tc.kt, err)
			}
			key, ok := priv.(*mldsa.PrivateKey)
			if !ok {
				t.Fatalf("got %T, want *mldsa.PrivateKey", priv)
			}
			if key.PublicKey().Parameters() != tc.params {
				t.Fatalf("got params %v, want %v", key.PublicKey().Parameters(), tc.params)
			}
			keys[tc.kt] = key

			pemBytes, err := PEMEncodePrivateKey(key)
			if err != nil {
				t.Fatalf("PEMEncodePrivateKey(%s): %v", tc.kt, err)
			}
			decoded, err := PEMDecodePrivateKey(pemBytes)
			if err != nil {
				t.Fatalf("PEMDecodePrivateKey(%s): %v", tc.kt, err)
			}
			decodedMLDSA, ok := decoded.(*mldsa.PrivateKey)
			if !ok || !decodedMLDSA.PublicKey().Equal(key.PublicKey()) {
				t.Fatalf("decoded ML-DSA key does not match original")
			}
			if !keyMatchesSource(key, StandardKeyGenerator{KeyType: tc.kt}) {
				t.Errorf("keyMatchesSource(%s) = false, want true", tc.kt)
			}
			if keyMatchesSource(key, StandardKeyGenerator{KeyType: P384}) {
				t.Errorf("keyMatchesSource(%s, P384) = true, want false", tc.kt)
			}
		})
	}

	if keyMatchesSource(keys[MLDSA44], StandardKeyGenerator{KeyType: MLDSA65}) {
		t.Error("MLDSA44 key should not match MLDSA65")
	}
	if keyMatchesSource(keys[MLDSA65], StandardKeyGenerator{KeyType: MLDSA87}) {
		t.Error("MLDSA65 key should not match MLDSA87")
	}
}

func TestMLDSACSRValidateAndTLS13Handshake(t *testing.T) {
	const domain = "pq.example.com"
	cfg := newWithCache(&Cache{
		cache:      make(map[string]Certificate),
		cacheIndex: make(map[string][]string),
		logger:     defaultTestLogger,
	}, Config{
		Storage:   &FileStorage{Path: t.TempDir()},
		KeySource: StandardKeyGenerator{KeyType: MLDSA44},
		OCSP:      OCSPConfig{DisableStapling: true},
		Logger:    defaultTestLogger,
	})

	// Create an ML-DSA-65 root CA and issue an ML-DSA-44 leaf certificate from a CertMagic CSR.
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ML-DSA Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.PublicKey(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := cfg.KeySource.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	leafKeyPEM, err := PEMEncodePrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := cfg.generateCSR(leafKey, []string{domain}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("CSR signature invalid: %v", err)
	}

	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

	if err := validateIssuedCertificate(&IssuedCertificate{Certificate: leafPEM}, leafKeyPEM, csr); err != nil {
		t.Fatalf("validateIssuedCertificate(ML-DSA): %v", err)
	}

	if _, err := cfg.CacheUnmanagedCertificatePEMBytes(t.Context(), leafPEM, leafKeyPEM, nil); err != nil {
		t.Fatalf("CacheUnmanagedCertificatePEMBytes(ML-DSA): %v", err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	srv := tls.Server(a, cfg.TLSConfig())
	cli := tls.Client(b, &tls.Config{ServerName: domain, RootCAs: roots})
	srvErr := make(chan error, 1)
	go func() { srvErr <- srv.HandshakeContext(ctx) }()
	if err := cli.HandshakeContext(ctx); err != nil {
		t.Fatalf("ML-DSA TLS 1.3 client handshake failed: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("ML-DSA TLS 1.3 server handshake failed: %v", err)
	}
	state := cli.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("got TLS version %x, want TLS 1.3", state.Version)
	}
	if _, ok := state.PeerCertificates[0].PublicKey.(*mldsa.PublicKey); !ok {
		t.Fatalf("expected ML-DSA peer leaf key, got %T", state.PeerCertificates[0].PublicKey)
	}
}

func TestMLDSAAccountKeyAndRollover(t *testing.T) {
	var seenAccountAlg, seenAccountKty, seenInnerAlg, seenInnerKty, seenOuterAlg string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := "http://" + r.Host
		w.Header().Set("Replay-Nonce", "bm9uY2U")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/directory":
			json.NewEncoder(w).Encode(map[string]string{
				"newNonce":   base + "/nonce",
				"newAccount": base + "/account",
				"newOrder":   base + "/order",
				"keyChange":  base + "/key-change",
			})
		case "/nonce":
		case "/account":
			var jws struct {
				Protected string
				Payload   string
			}
			if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
				t.Error(err)
				return
			}
			rawHead, _ := base64.RawURLEncoding.DecodeString(jws.Protected)
			var head struct {
				Alg string
				JWK struct {
					Kty string
					Alg string
				}
			}
			_ = json.Unmarshal(rawHead, &head)
			rawBody, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
			var body struct{ OnlyReturnExisting bool }
			_ = json.Unmarshal(rawBody, &body)
			if body.OnlyReturnExisting {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusBadRequest)
				json.NewEncoder(w).Encode(map[string]string{"type": acme.ProblemTypeAccountDoesNotExist})
				return
			}
			seenAccountAlg = head.Alg
			seenAccountKty = head.JWK.Kty
			w.Header().Set("Location", base+"/acct/1")
			fmt.Fprint(w, `{"status":"valid"}`)
		case "/key-change":
			var outer struct {
				Protected string
				Payload   string
			}
			if err := json.NewDecoder(r.Body).Decode(&outer); err != nil {
				t.Error(err)
				return
			}
			rawOuterHead, _ := base64.RawURLEncoding.DecodeString(outer.Protected)
			var outerHead struct{ Alg string }
			_ = json.Unmarshal(rawOuterHead, &outerHead)
			seenOuterAlg = outerHead.Alg

			rawOuterPayload, _ := base64.RawURLEncoding.DecodeString(outer.Payload)
			var inner struct{ Protected string }
			_ = json.Unmarshal(rawOuterPayload, &inner)
			rawInnerHead, _ := base64.RawURLEncoding.DecodeString(inner.Protected)
			var innerHead struct {
				Alg string
				JWK struct{ Kty string }
			}
			_ = json.Unmarshal(rawInnerHead, &innerHead)
			seenInnerAlg = innerHead.Alg
			seenInnerKty = innerHead.JWK.Kty
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx := t.Context()

	// 1. Register an account using an externally managed ML-DSA-44 crypto.Signer.
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger}
	issSigner := NewACMEIssuer(cfg, ACMEIssuer{
		CA:         srv.URL + "/directory",
		AccountKey: &testAccountSigner{mldsaKey},
		Agreed:     true,
	})
	if _, err := issSigner.newACMEClientWithAccount(ctx, false, false); err != nil {
		t.Fatalf("registering ML-DSA AccountKey: %v", err)
	}
	if seenAccountAlg != "ML-DSA-44" || seenAccountKty != "AKP" {
		t.Fatalf("got account JWS alg=%q kty=%q, want ML-DSA-44 / AKP", seenAccountAlg, seenAccountKty)
	}

	// 2. Roll over an existing ECDSA P-256 managed account to ML-DSA-44 via AccountKeySource.
	storage := &FileStorage{Path: t.TempDir()}
	cfg2 := &Config{Storage: storage, Logger: defaultTestLogger}
	iss := NewACMEIssuer(cfg2, ACMEIssuer{
		CA:               srv.URL + "/directory",
		Email:            "pqc@example.com",
		AccountKeySource: StandardKeyGenerator{KeyType: MLDSA44},
		Agreed:           true,
	})
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldAcct := acme.Account{
		Status:     acme.StatusValid,
		Contact:    []string{"mailto:pqc@example.com"},
		Location:   srv.URL + "/acct/1",
		PrivateKey: oldKey,
	}
	if err := iss.saveAccount(ctx, iss.CA, oldAcct); err != nil {
		t.Fatal(err)
	}

	updated, err := iss.RolloverAccountKey(ctx, nil)
	if err != nil {
		t.Fatalf("RolloverAccountKey to ML-DSA-44: %v", err)
	}
	if seenOuterAlg != "ES256" || seenInnerAlg != "ML-DSA-44" || seenInnerKty != "AKP" {
		t.Fatalf("got keyChange outer=%q inner=%q/%q, want ES256 and ML-DSA-44/AKP", seenOuterAlg, seenInnerAlg, seenInnerKty)
	}
	newKey, ok := updated.PrivateKey.(*mldsa.PrivateKey)
	if !ok || newKey.PublicKey().Parameters() != mldsa.MLDSA44() {
		t.Fatalf("got updated key %T, want ML-DSA-44", updated.PrivateKey)
	}
	reloaded, err := iss.loadAccount(ctx, iss.CA, "pqc@example.com")
	if err != nil {
		t.Fatalf("reloading rolled-over ML-DSA account: %v", err)
	}
	reloadedKey, ok := reloaded.PrivateKey.(*mldsa.PrivateKey)
	if !ok || !reloadedKey.PublicKey().Equal(newKey.PublicKey()) {
		t.Fatalf("reloaded account key does not match rolled-over ML-DSA key")
	}
}

func TestTLSALPNKeySourceMLDSA(t *testing.T) {
	chal := acme.Challenge{
		Type:             acme.ChallengeTypeTLSALPN01,
		Identifier:       acme.Identifier{Type: "dns", Value: "pq-alpn.example.com"},
		Token:            "tok",
		KeyAuthorization: "tok.thumbprint",
	}
	cert, err := makeTLSALPNChallengeCert(chal, StandardKeyGenerator{KeyType: MLDSA44})
	if err != nil {
		t.Fatalf("makeTLSALPNChallengeCert(MLDSA44): %v", err)
	}
	pub, ok := cert.Leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA44() {
		t.Fatalf("got TLS-ALPN cert public key %T, want ML-DSA-44", cert.Leaf.PublicKey)
	}
}

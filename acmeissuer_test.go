package certmagic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

const dummyCA = "https://example.com/acme/directory"

func TestACMEIssuerZeroValueDefaults(t *testing.T) {
	iss := &ACMEIssuer{}
	if iss.effectiveCA() != LetsEncryptProductionCA {
		t.Errorf("effectiveCA() = %q, want %q", iss.effectiveCA(), LetsEncryptProductionCA)
	}
	if iss.effectiveTestCA() != LetsEncryptStagingCA {
		t.Errorf("effectiveTestCA() = %q, want %q", iss.effectiveTestCA(), LetsEncryptStagingCA)
	}
	if iss.IssuerKey() != "acme-v02.api.letsencrypt.org-directory" {
		t.Errorf("IssuerKey() = %q, want v0.x-compatible key", iss.IssuerKey())
	}

	// Custom CA does NOT inherit Let's Encrypt staging as TestCA.
	custom := &ACMEIssuer{CA: "https://ca.internal/directory", Profile: "mtcshortlived"}
	if custom.effectiveTestCA() != "" {
		t.Errorf("custom effectiveTestCA() = %q, want empty", custom.effectiveTestCA())
	}
	if custom.IssuerKey() != "ca.internal-directory__mtcshortlived" {
		t.Errorf("IssuerKey() with profile = %q, want ca.internal-directory__mtcshortlived", custom.IssuerKey())
	}
}

func TestACMEIssuerGetDirectory(t *testing.T) {
	const terms = "https://example.com/terms"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/directory" {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"newNonce":"/nonce","newAccount":"/account","newOrder":"/order","meta":{"termsOfService":%q}}`, terms)
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	iss := &ACMEIssuer{
		CA:           srv.URL + "/directory",
		TestCA:       srv.URL + "/staging",
		TrustedRoots: roots,
	}
	dir, err := iss.GetDirectory(t.Context(), testEnv(&FileStorage{Path: t.TempDir()}))
	if err != nil {
		t.Fatal(err)
	}
	if dir.Meta == nil || dir.Meta.TermsOfService != terms {
		t.Errorf("got metadata %+v, want terms %s", dir.Meta, terms)
	}
}

func TestSelectPreferredChainPredicate(t *testing.T) {
	now := time.Now()
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeChainPEM := func(t *testing.T, curve elliptic.Curve, cn string) []byte {
		t.Helper()
		caKey, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(24 * time.Hour),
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
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2),
			DNSNames:     []string{"example.com"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...,
		)
	}

	p256Chain := acme.Certificate{URL: "https://ca.example/chain/p256", ChainPEM: makeChainPEM(t, elliptic.P256(), "Legacy P256 CA")}
	p384Chain := acme.Certificate{URL: "https://ca.example/chain/p384", ChainPEM: makeChainPEM(t, elliptic.P384(), "Modern P384 CA")}
	badChain := acme.Certificate{URL: "https://ca.example/chain/bad", ChainPEM: []byte("corrupt")}

	noP256 := func(chain []*x509.Certificate) bool {
		for _, c := range chain {
			if k, ok := c.PublicKey.(*ecdsa.PublicKey); ok && k.Curve == elliptic.P256() {
				return false
			}
		}
		return true
	}

	iss := &ACMEIssuer{
		Chains: ChainPreference{Prefer: noP256},
	}

	got := iss.selectPreferredChain([]acme.Certificate{badChain, p256Chain, p384Chain}, defaultTestLogger)
	if got.URL != p384Chain.URL {
		t.Fatalf("selectPreferredChain = %q, want %q", got.URL, p384Chain.URL)
	}

	issFallback := &ACMEIssuer{
		Chains: ChainPreference{
			Prefer:         func([]*x509.Certificate) bool { return false },
			RootCommonName: []string{"Modern P384 CA"},
		},
	}
	got = issFallback.selectPreferredChain([]acme.Certificate{badChain, p256Chain, p384Chain}, defaultTestLogger)
	if got.URL != p384Chain.URL {
		t.Fatalf("fallback selectPreferredChain = %q, want %q", got.URL, p384Chain.URL)
	}
}

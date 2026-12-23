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
	iss := NewACMEIssuer(&Config{Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger}, ACMEIssuer{
		CA:           srv.URL + "/directory",
		TestCA:       srv.URL + "/staging",
		TrustedRoots: roots,
	})
	dir, err := iss.GetDirectory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if dir.Meta == nil || dir.Meta.TermsOfService != terms {
		t.Errorf("got metadata %+v, want terms %s", dir.Meta, terms)
	}
}

func TestNewACMEIssuerInheritsDefaults(t *testing.T) {
	oldDefaults := DefaultACME
	t.Cleanup(func() { DefaultACME = oldDefaults })

	smallest := true
	DefaultACME.Profile = "shortlived"
	DefaultACME.DisableDistributedSolvers = true
	DefaultACME.PreferredChains = ChainPreference{Smallest: &smallest, RootCommonName: []string{"ISRG Root X2"}}
	DefaultACME.AccountKeySource = StandardKeyGenerator{KeyType: P521}
	DefaultACME.TLSALPNKeySource = StandardKeyGenerator{KeyType: P521}

	cfg := &Config{Storage: &FileStorage{Path: t.TempDir()}, Logger: defaultTestLogger}
	iss := NewACMEIssuer(cfg, ACMEIssuer{CA: dummyCA})

	if iss.Profile != "shortlived" {
		t.Errorf("Profile = %q, want %q", iss.Profile, "shortlived")
	}
	if !iss.DisableDistributedSolvers {
		t.Error("DisableDistributedSolvers = false, want true")
	}
	if iss.PreferredChains.Smallest == nil || !*iss.PreferredChains.Smallest || len(iss.PreferredChains.RootCommonName) != 1 {
		t.Errorf("PreferredChains = %+v, want inherited default", iss.PreferredChains)
	}
	if iss.AccountKeySource != DefaultACME.AccountKeySource {
		t.Errorf("AccountKeySource = %#v, want %#v", iss.AccountKeySource, DefaultACME.AccountKeySource)
	}
	if iss.TLSALPNKeySource != DefaultACME.TLSALPNKeySource {
		t.Errorf("TLSALPNKeySource = %#v, want %#v", iss.TLSALPNKeySource, DefaultACME.TLSALPNKeySource)
	}

	// Explicit values must not be overwritten by DefaultACME.
	custom := NewACMEIssuer(cfg, ACMEIssuer{
		CA:               dummyCA,
		Profile:          "classic",
		PreferredChains:  ChainPreference{AnyCommonName: []string{"YE1"}},
		AccountKeySource: StandardKeyGenerator{KeyType: P384},
		TLSALPNKeySource: StandardKeyGenerator{KeyType: P384},
	})
	if custom.Profile != "classic" {
		t.Errorf("explicit Profile overwritten: got %q", custom.Profile)
	}
	if len(custom.PreferredChains.AnyCommonName) != 1 || custom.PreferredChains.Smallest != nil {
		t.Errorf("explicit PreferredChains overwritten: got %+v", custom.PreferredChains)
	}
	if custom.AccountKeySource != (StandardKeyGenerator{KeyType: P384}) {
		t.Errorf("explicit AccountKeySource overwritten: got %#v", custom.AccountKeySource)
	}
	if custom.TLSALPNKeySource != (StandardKeyGenerator{KeyType: P384}) {
		t.Errorf("explicit TLSALPNKeySource overwritten: got %#v", custom.TLSALPNKeySource)
	}

	// Explicit Prefer predicate alone must prevent inheriting DefaultACME.PreferredChains.
	predOnly := NewACMEIssuer(cfg, ACMEIssuer{
		CA:              dummyCA,
		PreferredChains: ChainPreference{Prefer: func([]*x509.Certificate) bool { return true }},
	})
	if predOnly.PreferredChains.Prefer == nil || predOnly.PreferredChains.Smallest != nil || len(predOnly.PreferredChains.RootCommonName) != 0 {
		t.Errorf("explicit Prefer overwritten by DefaultACME: got %+v", predOnly.PreferredChains)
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
		Logger:          defaultTestLogger,
		PreferredChains: ChainPreference{Prefer: noP256},
	}

	// Skips corrupt and P-256 chains to pick the P-384 chain.
	got := iss.selectPreferredChain([]acme.Certificate{badChain, p256Chain, p384Chain})
	if got.URL != p384Chain.URL {
		t.Fatalf("selectPreferredChain = %q, want %q", got.URL, p384Chain.URL)
	}

	// Falls back to AnyCommonName / RootCommonName when Prefer doesn't match,
	// without panicking on corrupt chains.
	issFallback := &ACMEIssuer{
		Logger: defaultTestLogger,
		PreferredChains: ChainPreference{
			Prefer:         func([]*x509.Certificate) bool { return false },
			RootCommonName: []string{"Modern P384 CA"},
		},
	}
	got = issFallback.selectPreferredChain([]acme.Certificate{badChain, p256Chain, p384Chain})
	if got.URL != p384Chain.URL {
		t.Fatalf("fallback selectPreferredChain = %q, want %q", got.URL, p384Chain.URL)
	}
}

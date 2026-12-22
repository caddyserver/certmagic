package certmagic

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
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

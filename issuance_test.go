package certmagic

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

// invalidIssuer returns a successful response that cannot satisfy the request.
type invalidIssuer struct {
	fakeIssuer
	defect string
}

func (i *invalidIssuer) Issue(ctx context.Context, csr *x509.CertificateRequest) (*IssuedCertificate, error) {
	request := *csr
	switch i.defect {
	case "wrong name":
		request.DNSNames = []string{"other.example"}
	case "wrong key":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		request.PublicKey = key.Public()
	}
	issued, err := i.fakeIssuer.Issue(ctx, &request)
	if err != nil {
		return nil, err
	}
	switch i.defect {
	case "nil result":
		return nil, nil
	case "invalid PEM":
		issued.Certificate = []byte("not a certificate")
	case "bad intermediate":
		issued.Certificate = append(issued.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid DER")})...)
	}
	return issued, nil
}

func TestInvalidIssuerFallback(t *testing.T) {
	const name = "example.com"
	for _, op := range []string{"obtain", "renew"} {
		for _, defect := range []string{"invalid PEM", "wrong key", "wrong name", "bad intermediate", "nil result"} {
			t.Run(op+"/"+defect, func(t *testing.T) {
				ctx := t.Context()
				bad := &invalidIssuer{fakeIssuer: fakeIssuer{key: "bad"}, defect: defect}
				// ZeroSSL receives a CN-only CSR for short DNS names. Validation
				// must still check the SAN requested in the original CSR.
				if defect == "wrong name" {
					bad.key = zerosslIssuerKey
				}
				good := &fakeIssuer{key: "good"}
				cfg := newWithCache(new(Cache), Config{Storage: &FileStorage{Path: t.TempDir()}, Issuers: []Issuer{bad, good}, Logger: defaultTestLogger})
				var err error
				if op == "renew" {
					old := testIssuedCertResource(t, bad, name, time.Now().Add(-85*24*time.Hour))
					if err := cfg.saveCertResource(ctx, bad, old); err != nil {
						t.Fatal(err)
					}
					err = cfg.RenewCertSync(ctx, name, true)
					previous, loadErr := cfg.loadCertResource(ctx, bad, name, cfg.Storage)
					if loadErr != nil || !bytes.Equal(previous.CertificatePEM, old.CertificatePEM) || !bytes.Equal(previous.PrivateKeyPEM, old.PrivateKeyPEM) {
						t.Fatalf("previous certificate or key changed after rejection: %v", loadErr)
					}
				} else {
					err = cfg.ObtainCertSync(ctx, name)
					if cfg.Storage.Exists(ctx, StorageKeys.CertsSitePrefix(bad.key, name)) {
						t.Fatal("saved rejected issuer assets")
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				if bad.issueCalls != 1 || good.issueCalls != 1 {
					t.Fatalf("issuer attempts = %d, %d, want one each", bad.issueCalls, good.issueCalls)
				}
				saved, err := cfg.loadCertResource(ctx, good, name, cfg.Storage)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(saved.CertificatePEM, good.certPEM) {
					t.Fatal("did not save fallback certificate")
				}
				if _, err := tls.X509KeyPair(saved.CertificatePEM, saved.PrivateKeyPEM); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestInvalidRenewalPreservesAssets(t *testing.T) {
	const name = "example.com"
	ctx := t.Context()
	bad := &invalidIssuer{fakeIssuer: fakeIssuer{key: "bad"}, defect: "wrong name"}
	cfg := newWithCache(new(Cache), Config{Storage: &FileStorage{Path: t.TempDir()}, Issuers: []Issuer{bad}, Logger: defaultTestLogger, ReusePrivateKeys: true})
	old := testIssuedCertResource(t, bad, name, time.Now())
	if err := cfg.saveCertResource(ctx, bad, old); err != nil {
		t.Fatal(err)
	}
	keys := []string{StorageKeys.SiteCert(bad.key, name), StorageKeys.SitePrivateKey(bad.key, name), StorageKeys.SiteMeta(bad.key, name)}
	read := func(key string) []byte {
		t.Helper()
		b, err := cfg.Storage.Load(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := make(map[string][]byte)
	for _, key := range keys {
		before[key] = read(key)
	}
	if err := cfg.RenewCertSync(ctx, name, true); err == nil || bad.issueCalls != 1 {
		t.Fatalf("expected rejection after one attempt, got %v (%d attempts)", err, bad.issueCalls)
	}
	for _, key := range keys {
		if !bytes.Equal(read(key), before[key]) {
			t.Errorf("failed renewal changed %s", key)
		}
	}
}

func TestIssuedCertificateSubjects(t *testing.T) {
	cfg := &Config{Logger: defaultTestLogger}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"*.example.com", "bücher.example", "192.0.2.1", "2001:db8::1", "user@example.com", "spiffe://example.com/service"} {
		t.Run(name, func(t *testing.T) {
			csr, err := cfg.generateCSR(key, []string{name}, false)
			if err != nil {
				t.Fatal(err)
			}
			issuer := new(fakeIssuer)
			cert, err := issuer.Issue(t.Context(), csr)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateIssuedCertificate(cert, keyPEM, csr); err != nil {
				t.Fatal(err)
			}
			other, err := issuer.Issue(t.Context(), &x509.CertificateRequest{PublicKey: key.Public(), DNSNames: []string{"other.example"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := validateIssuedCertificate(other, keyPEM, csr); err == nil {
				t.Fatal("accepted an unrelated subject")
			}
		})
	}
}

// Clients accept some things that Go doesn't, or that differ from
// the request in ways that don't matter; don't reject those.
func TestIssuedCertificateLeniency(t *testing.T) {
	cfg := &Config{Logger: defaultTestLogger}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(t *testing.T, name string) (*IssuedCertificate, *x509.CertificateRequest) {
		t.Helper()
		csr, err := cfg.generateCSR(key, []string{name}, false)
		if err != nil {
			t.Fatal(err)
		}
		issued, err := new(fakeIssuer).Issue(t.Context(), csr)
		if err != nil {
			t.Fatal(err)
		}
		return issued, csr
	}

	t.Run("intermediate with negative serial number", func(t *testing.T) {
		issued, csr := issue(t, "example.com")
		intermediate, _, _ := mustIssueTestCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(0x55667788)}, nil, nil)
		// Go doesn't create these either, so flip the sign bit in the encoded one
		serial := []byte{0x02, 0x04, 0x55, 0x66, 0x77, 0x88}
		negative := []byte{0x02, 0x04, 0xd5, 0x66, 0x77, 0x88}
		der := bytes.Replace(intermediate.Raw, serial, negative, 1)
		if _, err := x509.ParseCertificate(der); err == nil {
			t.Fatal("expected Go to refuse the intermediate")
		}
		issued.Certificate = append(issued.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		if err := validateIssuedCertificate(issued, keyPEM, csr); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("email address case", func(t *testing.T) {
		issued, _ := issue(t, "User@Example.com")
		_, csr := issue(t, "user@example.com")
		if err := validateIssuedCertificate(issued, keyPEM, csr); err != nil {
			t.Fatal(err)
		}
	})
}

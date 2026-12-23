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

type invalidIssuer struct {
	fakeIssuer
	defect string
}

func (i *invalidIssuer) Issue(ctx context.Context, req IssueRequest) (*IssuedCertificate, error) {
	csrCopy := *req.CSR
	switch i.defect {
	case "wrong name":
		csrCopy.DNSNames = []string{"other.example"}
	case "wrong key":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		csrCopy.PublicKey = key.Public()
	}
	reqCopy := req
	reqCopy.CSR = &csrCopy
	issued, err := i.fakeIssuer.Issue(ctx, reqCopy)
	if err != nil {
		return nil, err
	}
	switch i.defect {
	case "nil result":
		return nil, nil
	case "invalid PEM":
		issued.Chain.ChainPEM = []byte("not a certificate")
	case "bad intermediate":
		issued.Chain.ChainPEM = append(issued.Chain.ChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid DER")})...)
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
				good := &fakeIssuer{key: "good"}
				policy := Policy{Issuers: []Issuer{bad, good}}
				mgr := newTestManager(t, Options{Policy: policy})
				storage := mgr.storageFor(&policy)

				var err error
				if op == "renew" {
					old := testIssuedCertResource(t, bad, name, time.Now().Add(-85*24*time.Hour))
					if err := mgr.saveCertResource(ctx, &policy, bad.key, old); err != nil {
						t.Fatal(err)
					}
					_, err = mgr.Renew(ctx, name, WithForce())
					previous, loadErr := mgr.loadCertResource(ctx, &policy, bad, "", name, storage)
					if loadErr != nil || !bytes.Equal(previous.CertificatePEM, old.CertificatePEM) || !bytes.Equal(previous.PrivateKeyPEM, old.PrivateKeyPEM) {
						t.Fatalf("previous certificate or key changed after rejection: %v", loadErr)
					}
				} else {
					err = mgr.Obtain(ctx, name)
					if storage.Exists(ctx, StorageKeys.CertsSitePrefix(bad.key, name)) {
						t.Fatal("saved rejected issuer assets")
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				if bad.issueCalls != 1 || good.issueCalls != 1 {
					t.Fatalf("issuer attempts = %d, %d, want one each", bad.issueCalls, good.issueCalls)
				}
				saved, err := mgr.loadCertResource(ctx, &policy, good, "", name, storage)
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
	policy := Policy{Issuers: []Issuer{bad}, ReusePrivateKeys: true}
	mgr := newTestManager(t, Options{Policy: policy})
	storage := mgr.storageFor(&policy)

	old := testIssuedCertResource(t, bad, name, time.Now())
	if err := mgr.saveCertResource(ctx, &policy, bad.key, old); err != nil {
		t.Fatal(err)
	}
	keys := []string{StorageKeys.SiteCert(bad.key, name), StorageKeys.SitePrivateKey(bad.key, name), StorageKeys.SiteMeta(bad.key, name)}
	read := func(key string) []byte {
		t.Helper()
		b, err := storage.Load(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	before := make(map[string][]byte)
	for _, key := range keys {
		before[key] = read(key)
	}
	if _, err := mgr.Renew(ctx, name, WithForce()); err == nil || bad.issueCalls != 1 {
		t.Fatalf("expected rejection after one attempt, got %v (%d attempts)", err, bad.issueCalls)
	}
	for _, key := range keys {
		if !bytes.Equal(read(key), before[key]) {
			t.Errorf("failed renewal changed %s", key)
		}
	}
}

func TestIssuedCertificateSubjects(t *testing.T) {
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
			csr, err := GenerateCSR(key, []string{name})
			if err != nil {
				t.Fatal(err)
			}
			issuer := new(fakeIssuer)
			cert, err := issuer.Issue(t.Context(), IssueRequest{Identifiers: []string{name}, PrivateKey: key, CSR: csr})
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateIssuedCertificate(cert, keyPEM, csr); err != nil {
				t.Fatal(err)
			}
			other, err := issuer.Issue(t.Context(), IssueRequest{
				Identifiers: []string{"other.example"},
				PrivateKey:  key,
				CSR:         &x509.CertificateRequest{PublicKey: key.Public(), DNSNames: []string{"other.example"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := ValidateIssuedCertificate(other, keyPEM, csr); err == nil {
				t.Fatal("accepted an unrelated subject")
			}
		})
	}
}

func TestIssuedCertificateLeniency(t *testing.T) {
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
		csr, err := GenerateCSR(key, []string{name})
		if err != nil {
			t.Fatal(err)
		}
		issued, err := new(fakeIssuer).Issue(t.Context(), IssueRequest{Identifiers: []string{name}, PrivateKey: key, CSR: csr})
		if err != nil {
			t.Fatal(err)
		}
		return issued, csr
	}

	t.Run("intermediate with negative serial number", func(t *testing.T) {
		issued, csr := issue(t, "example.com")
		intermediate, _, _ := mustIssueTestCertificate(t, &x509.Certificate{SerialNumber: big.NewInt(0x55667788)}, nil, nil)
		serial := []byte{0x02, 0x04, 0x55, 0x66, 0x77, 0x88}
		negative := []byte{0x02, 0x04, 0xd5, 0x66, 0x77, 0x88}
		der := bytes.Replace(intermediate.Raw, serial, negative, 1)
		if _, err := x509.ParseCertificate(der); err == nil {
			t.Fatal("expected Go to refuse the intermediate")
		}
		issued.Chain.ChainPEM = append(issued.Chain.ChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		if err := ValidateIssuedCertificate(issued, keyPEM, csr); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("email address case", func(t *testing.T) {
		issued, _ := issue(t, "User@Example.com")
		_, csr := issue(t, "user@example.com")
		if err := ValidateIssuedCertificate(issued, keyPEM, csr); err != nil {
			t.Fatal(err)
		}
	})
}

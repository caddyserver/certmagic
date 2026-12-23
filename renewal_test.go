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
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type renewalIssuer struct {
	id          string
	ca          *x509.Certificate
	key         crypto.Signer
	calls       int
	fail        error
	beforeIssue func()
	extraNames  []string
}

func (i *renewalIssuer) IssuerKey() string { return i.id }

func (i *renewalIssuer) Issue(_ context.Context, req IssueRequest) (*IssuedCertificate, error) {
	i.calls++
	if i.beforeIssue != nil {
		i.beforeIssue()
	}
	if i.fail != nil {
		return nil, i.fail
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(int64(i.calls)),
		DNSNames:     append(i.extraNames[:len(i.extraNames):len(i.extraNames)], req.CSR.DNSNames...),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, i.ca, req.CSR.PublicKey, i.key)
	if err != nil {
		return nil, err
	}
	return &IssuedCertificate{Chain: CertificateChain{ChainPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}}, nil
}

func newRenewalTest(t *testing.T, name string) (*Manager, *Policy, *renewalIssuer) {
	t.Helper()
	ca, key, _ := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Renewal test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}, nil, nil)
	issuer := &renewalIssuer{id: "renewal-test", ca: ca, key: key}
	policy := Policy{
		Issuers: []Issuer{issuer},
		OCSP:    OCSPConfig{DisableStapling: true},
	}
	mgr := newTestManager(t, Options{Policy: policy})
	if err := mgr.Obtain(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.CacheManagedCertificate(t.Context(), name); err != nil {
		t.Fatal(err)
	}
	return mgr, &policy, issuer
}

func servedLeaf(t *testing.T, mgr *Manager, ca *x509.Certificate, name string) *x509.Certificate {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	server := tls.Server(a, mgr.TLSConfig())
	client := tls.Client(b, &tls.Config{ServerName: name, RootCAs: roots})
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	if err := client.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return client.ConnectionState().PeerCertificates[0]
}

func TestRenewLiveCache(t *testing.T) {
	const name = "site.example"
	for _, tc := range []struct {
		name                      string
		reuse, rotate, wantNewKey bool
	}{
		{"default", false, false, true},
		{"keep key", true, false, false},
		{"override reuse", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mgr, policy, issuer := newRenewalTest(t, name)
			policy.ReusePrivateKeys = tc.reuse
			mgr.Reconfigure(ReconfigureOptions{Policy: policy})

			old := servedLeaf(t, mgr, issuer.ca, name)
			opts := []RenewOption{WithLiveCache()}
			if tc.rotate {
				opts = append(opts, WithRotateKey())
			}
			renewed, err := mgr.Renew(t.Context(), name, opts...)
			if err != nil {
				t.Fatal(err)
			}
			got := servedLeaf(t, mgr, issuer.ca, name)
			if old.Equal(got) || !renewed.Leaf.Equal(got) {
				t.Fatal("handshake did not serve the replacement")
			}
			changed := !bytes.Equal(old.RawSubjectPublicKeyInfo, got.RawSubjectPublicKeyInfo)
			if changed != tc.wantNewKey {
				t.Fatalf("key changed=%v, want %v", changed, tc.wantNewKey)
			}
			spec := mgr.specsForPolicy(t.Context(), policy)[0]
			stored, err := mgr.loadManagedCertificate(t.Context(), policy, spec, name, mgr.storageFor(policy))
			if err != nil {
				t.Fatal(err)
			}
			if !got.Equal(stored.Leaf) {
				t.Fatal("served and stored certificates differ")
			}
		})
	}
}

type rejectRenewalStore struct{ Storage }

func (s rejectRenewalStore) Store(ctx context.Context, key string, b []byte) error {
	if key == StorageKeys.SiteCert("renewal-test", "site.example") {
		return errors.New("storage unavailable")
	}
	return s.Storage.Store(ctx, key, b)
}

func TestRenewLiveCacheFailure(t *testing.T) {
	const name = "site.example"
	for _, failure := range []string{"issuer", "storage", "missing assets", "denied"} {
		t.Run(failure, func(t *testing.T) {
			mgr, policy, issuer := newRenewalTest(t, name)
			old := servedLeaf(t, mgr, issuer.ca, name)
			switch failure {
			case "issuer":
				issuer.fail = errors.New("issuer unavailable")
			case "storage":
				mgr.Reconfigure(ReconfigureOptions{Storage: rejectRenewalStore{mgr.storageFor(policy)}})
			case "missing assets":
				if err := mgr.storageFor(policy).Delete(t.Context(), StorageKeys.CertsSitePrefix(issuer.IssuerKey(), name)); err != nil {
					t.Fatal(err)
				}
			case "denied":
				policy.OnDemand = &OnDemandPolicy{DecisionFunc: func(context.Context, string) error { return errors.New("denied") }}
				mgr.Reconfigure(ReconfigureOptions{Policy: policy})
			}
			if _, err := mgr.Renew(t.Context(), name, WithLiveCache(), WithRotateKey()); err == nil {
				t.Fatal("expected renewal error")
			}
			if (failure == "denied" || failure == "missing assets") && issuer.calls != 1 {
				t.Fatal("unexpected issuance attempt")
			}
			if !old.Equal(servedLeaf(t, mgr, issuer.ca, name)) {
				t.Fatal("lost working certificate after failed renewal")
			}
		})
	}
}

func TestRenewLiveCacheMissingInStorage(t *testing.T) {
	const name = "example.com"
	mgr, policy, issuer := newRenewalTest(t, name)
	if err := mgr.storageFor(policy).Delete(t.Context(), StorageKeys.CertsSitePrefix(issuer.id, name)); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Renew(t.Context(), name, WithLiveCache()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("got error %v, want %v", err, fs.ErrNotExist)
	}
	if issuer.calls != 1 {
		t.Errorf("a new certificate was obtained")
	}
}

func TestRenewLiveCacheNameOrder(t *testing.T) {
	const name = "www.example.com"
	mgr, _, issuer := newRenewalTest(t, name)
	issuer.extraNames = []string{"example.com"}
	cert, err := mgr.Renew(t.Context(), name, WithLiveCache())
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Names) != 2 || cert.Names[0] != name {
		t.Errorf("got names %v, want %s first", cert.Names, name)
	}
}

func TestRenewLiveCacheExactName(t *testing.T) {
	mgr, _, issuer := newRenewalTest(t, "*.example.com")
	for _, name := range []string{"unknown.test", "sub.example.com"} {
		if _, err := mgr.Renew(t.Context(), name, WithLiveCache()); err == nil {
			t.Fatalf("renewed %q", name)
		}
	}
	if issuer.calls != 1 {
		t.Fatal("unexpected issuance")
	}
	cert, err := mgr.Renew(t.Context(), "*.example.com", WithLiveCache())
	if err != nil {
		t.Fatal(err)
	}
	if !servedLeaf(t, mgr, issuer.ca, "sub.example.com").Equal(cert.Leaf) {
		t.Fatal("wildcard not replaced")
	}
}

func TestRenewLiveCacheConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		defer time.Sleep(2 * lockFreshnessInterval)
		const name = "site.example"
		mgr, _, issuer := newRenewalTest(t, name)
		started, release := make(chan struct{}), make(chan struct{})
		issuer.beforeIssue = func() { close(started); <-release }
		type result struct {
			cert Certificate
			err  error
		}
		results := make(chan result, 2)
		renew := func() {
			c, err := mgr.Renew(t.Context(), name, WithLiveCache())
			results <- result{c, err}
		}
		go renew()
		<-started
		waitCtx, cancel := context.WithCancel(t.Context())
		waitErr := make(chan error, 1)
		go func() {
			_, err := mgr.Renew(waitCtx, name, WithLiveCache())
			waitErr <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-waitErr; !errors.Is(err, context.Canceled) {
			t.Errorf("canceled waiter: %v", err)
		}
		go renew()
		synctest.Wait()
		close(release)
		a, b := <-results, <-results
		if a.err != nil || b.err != nil || a.cert.hash != b.cert.hash || issuer.calls != 2 {
			t.Fatalf("renewal errors: %v, %v, total issues: %d", a.err, b.err, issuer.calls)
		}
	})
}

func TestRenewLiveCacheUnmanaged(t *testing.T) {
	const name = "unmanaged.example"
	mgr, _, issuer := newRenewalTest(t, "other.example")
	res := testIssuedCertResource(t, issuer, name, time.Now())
	if _, err := mgr.AddUnmanagedPEM(t.Context(), res.CertificatePEM, res.PrivateKeyPEM, UnmanagedOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Renew(t.Context(), name, WithLiveCache()); err == nil || issuer.calls != 1 {
		t.Fatalf("unmanaged renewal: %v, issuance attempts %d", err, issuer.calls)
	}
}

func TestRenewLiveCacheIssuerFallback(t *testing.T) {
	const name = "site.example"
	mgr, policy, first := newRenewalTest(t, name)
	old := servedLeaf(t, mgr, first.ca, name)
	first.fail = errors.New("issuer unavailable")
	fallback := &renewalIssuer{id: "fallback", ca: first.ca, key: first.key}
	fallback.beforeIssue = func() {
		if !servedLeaf(t, mgr, first.ca, name).Equal(old) {
			t.Fatal("original certificate changed during issuance")
		}
	}
	policy.Issuers = append(policy.Issuers, fallback)
	policy.LoadFirstUsableCert = true
	mgr.Reconfigure(ReconfigureOptions{Policy: policy})

	fresh, err := mgr.Renew(t.Context(), name, WithLiveCache())
	if err != nil {
		t.Fatal(err)
	}
	if fresh.issuerKey != fallback.id || fresh.Leaf.Equal(old) || !servedLeaf(t, mgr, first.ca, name).Equal(fresh.Leaf) {
		t.Fatal("expected replacement from fallback issuer to be served")
	}
}

func TestRenewLiveCacheDuringMaintenance(t *testing.T) {
	const name = "site.example"
	mgr, policy, issuer := newRenewalTest(t, name)
	old := mgr.MatchingCertificates(name)[0]
	if _, err := mgr.Renew(t.Context(), name, WithForce()); err != nil {
		t.Fatal(err)
	}
	spec := mgr.specsForPolicy(t.Context(), policy)[0]
	issuer.beforeIssue = func() {
		if _, err := mgr.reloadManagedCertificate(t.Context(), policy, spec, old); err != nil {
			t.Error(err)
		}
	}
	fresh, err := mgr.Renew(t.Context(), name, WithLiveCache())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(mgr.MatchingCertificates(name)); n != 1 {
		t.Errorf("expected one cached certificate, got %d", n)
	}
	if !servedLeaf(t, mgr, issuer.ca, name).Equal(fresh.Leaf) {
		t.Error("forced renewal is not served")
	}
}

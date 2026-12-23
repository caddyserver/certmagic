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
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

func TestCertificateNeedsRenewalConcurrentCacheOptions(t *testing.T) {
	certCache := &Cache{logger: defaultTestLogger}
	cacheOptions := CacheOptions{
		GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
		RenewCheckInterval: time.Minute,
	}
	certCache.SetOptions(cacheOptions)

	now := time.Now()
	cert := Certificate{Certificate: tls.Certificate{Leaf: &x509.Certificate{
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
	}}}
	cfg := &Config{
		certCache:  certCache,
		DisableARI: true,
		Logger:     defaultTestLogger,
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 10_000; i++ {
			cacheOptions.RenewCheckInterval = time.Duration(i%2+1) * time.Minute
			certCache.SetOptions(cacheOptions)
		}
	}()
	go func() {
		defer wg.Done()
		<-start
		for i := 0; i < 10_000; i++ {
			cert.NeedsRenewal(cfg)
		}
	}()
	close(start)
	wg.Wait()
}

func TestCertNeedsRenewalARIWindowWithoutSelectedTime(t *testing.T) {
	certCache := &Cache{logger: defaultTestLogger}
	certCache.SetOptions(CacheOptions{
		GetConfigForCert:   func(Certificate) (*Config, error) { return nil, nil },
		RenewCheckInterval: time.Hour,
	})
	cfg := &Config{
		certCache:          certCache,
		RenewalWindowRatio: DefaultRenewalWindowRatio,
		Logger:             defaultTestLogger,
	}

	now := time.Now()
	leaf := &x509.Certificate{
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(89 * 24 * time.Hour),
	}

	for _, tc := range []struct {
		desc        string
		windowStart time.Time
		windowEnd   time.Time
		expect      bool
	}{
		{
			desc:        "window in the future",
			windowStart: now.Add(50 * 24 * time.Hour),
			windowEnd:   now.Add(52 * 24 * time.Hour),
			expect:      false,
		},
		{
			desc:        "window in the past",
			windowStart: now.Add(-2 * 24 * time.Hour),
			windowEnd:   now.Add(-24 * time.Hour),
			expect:      true,
		},
	} {
		// a window exists but no time has been selected within it
		var ari acme.RenewalInfo
		ari.SuggestedWindow.Start = tc.windowStart
		ari.SuggestedWindow.End = tc.windowEnd

		if actual := cfg.certNeedsRenewal([]*x509.Certificate{leaf}, ari, false); actual != tc.expect {
			t.Errorf("%s: expected needs renewal to be %t, got %t", tc.desc, tc.expect, actual)
		}
	}
}

func TestUnexportedGetCertificate(t *testing.T) {
	certCache := &Cache{cache: make(map[string]Certificate), cacheIndex: make(map[string][]string), logger: defaultTestLogger}
	cfg := &Config{Logger: defaultTestLogger, certCache: certCache}

	// When cache is empty
	if _, matched, defaulted := cfg.getCertificateFromCache(&tls.ClientHelloInfo{ServerName: "example.com"}); matched || defaulted {
		t.Errorf("Got a certificate when cache was empty; matched=%v, defaulted=%v", matched, defaulted)
	}

	// When cache has one certificate in it
	firstCert := Certificate{Names: []string{"example.com"}}
	certCache.cache["0xdeadbeef"] = firstCert
	certCache.cacheIndex["example.com"] = []string{"0xdeadbeef"}
	if cert, matched, defaulted := cfg.getCertificateFromCache(&tls.ClientHelloInfo{ServerName: "example.com"}); !matched || defaulted || cert.Names[0] != "example.com" {
		t.Errorf("Didn't get a cert for 'example.com' or got the wrong one: %v, matched=%v, defaulted=%v", cert, matched, defaulted)
	}

	// When retrieving wildcard certificate
	certCache.cache["0xb01dface"] = Certificate{Names: []string{"*.example.com"}}
	certCache.cacheIndex["*.example.com"] = []string{"0xb01dface"}
	if cert, matched, defaulted := cfg.getCertificateFromCache(&tls.ClientHelloInfo{ServerName: "sub.example.com"}); !matched || defaulted || cert.Names[0] != "*.example.com" {
		t.Errorf("Didn't get wildcard cert for 'sub.example.com' or got the wrong one: %v, matched=%v, defaulted=%v", cert, matched, defaulted)
	}

	// When no certificate matches and SNI is provided, return no certificate (should be TLS alert)
	if cert, matched, defaulted := cfg.getCertificateFromCache(&tls.ClientHelloInfo{ServerName: "nomatch"}); matched || defaulted {
		t.Errorf("Expected matched=false, defaulted=false; but got matched=%v, defaulted=%v (cert: %v)", matched, defaulted, cert)
	}
}

func TestCacheCertificate(t *testing.T) {
	certCache := &Cache{cache: make(map[string]Certificate), cacheIndex: make(map[string][]string), logger: defaultTestLogger}

	certCache.cacheCertificate(Certificate{Names: []string{"example.com", "sub.example.com"}, hash: "foobar", Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now()}}})
	if len(certCache.cache) != 1 {
		t.Errorf("Expected length of certificate cache to be 1")
	}
	if _, ok := certCache.cache["foobar"]; !ok {
		t.Error("Expected first cert to be cached by key 'foobar', but it wasn't")
	}
	if _, ok := certCache.cacheIndex["example.com"]; !ok {
		t.Error("Expected first cert to be keyed by 'example.com', but it wasn't")
	}
	if _, ok := certCache.cacheIndex["sub.example.com"]; !ok {
		t.Error("Expected first cert to be keyed by 'sub.example.com', but it wasn't")
	}

	// using same cache; and has cert with overlapping name, but different hash
	certCache.cacheCertificate(Certificate{Names: []string{"example.com"}, hash: "barbaz", Certificate: tls.Certificate{Leaf: &x509.Certificate{NotAfter: time.Now()}}})
	if _, ok := certCache.cache["barbaz"]; !ok {
		t.Error("Expected second cert to be cached by key 'barbaz.com', but it wasn't")
	}
	if hashes, ok := certCache.cacheIndex["example.com"]; !ok {
		t.Error("Expected second cert to be keyed by 'example.com', but it wasn't")
	} else if !reflect.DeepEqual(hashes, []string{"foobar", "barbaz"}) {
		t.Errorf("Expected second cert to map to 'barbaz' but it was %v instead", hashes)
	}
}

func TestSubjectQualifiesForCert(t *testing.T) {
	for i, test := range []struct {
		host   string
		expect bool
	}{
		{"hostname", true},
		{"example.com", true},
		{"sub.example.com", true},
		{"Sub.Example.COM", true},
		{"127.0.0.1", true},
		{"127.0.1.5", true},
		{"69.123.43.94", true},
		{"::1", true},
		{"::", true},
		{"0.0.0.0", true},
		{"", false},
		{" ", false},
		{"*.example.com", true},
		{"*.*.example.com", true},
		{"sub.*.example.com", false},
		{"*sub.example.com", false},
		{"**.tld", false},
		{"*", true},
		{"*.tld", true},
		{".tld", false},
		{"example.com.", false},
		{"localhost", true},
		{"foo.localhost", true},
		{"local", true},
		{"192.168.1.3", true},
		{"10.0.2.1", true},
		{"169.112.53.4", true},
		{"$hostname", false},
		{"%HOSTNAME%", false},
		{"{hostname}", false},
		{"hostname!", false},
		{"<hostname>", false},
		{"# hostname", false},
		{"// hostname", false},
		{"user@hostname", false},
		{"hostname;", false},
		{`"hostname"`, false},
	} {
		actual := SubjectQualifiesForCert(test.host)
		if actual != test.expect {
			t.Errorf("Test %d: Expected SubjectQualifiesForCert(%s)=%v, but got %v",
				i, test.host, test.expect, actual)
		}
	}
}

func TestSubjectQualifiesForPublicCert(t *testing.T) {
	for i, test := range []struct {
		host   string
		expect bool
	}{
		{"hostname", true},
		{"example.com", true},
		{"sub.example.com", true},
		{"Sub.Example.COM", true},
		{"127.0.0.1", false},
		{"127.0.1.5", false},
		{"1.2.3.4", true},
		{"69.123.43.94", true},
		{"::1", false},
		{"::", false},
		{"0.0.0.0", false},
		{"", false},
		{" ", false},
		{"*.example.com", true},
		{"*.*.example.com", false},
		{"sub.*.example.com", false},
		{"*sub.example.com", false},
		{"*", false},     // won't be trusted by browsers
		{"*.tld", false}, // won't be trusted by browsers
		{".tld", false},
		{"example.com.", false},
		{"localhost", false},
		{"foo.localhost", false},
		{"local", true},
		{"foo.local", false},
		{"foo.bar.local", false},
		{"foo.internal", false},
		{"foo.bar.internal", false},
		{"foo.home.arpa", false},
		{"foo.bar.home.arpa", false},
		{"192.168.1.3", false},
		{"10.0.2.1", false},
		{"169.112.53.4", true},
		{"$hostname", false},
		{"%HOSTNAME%", false},
		{"{hostname}", false},
		{"hostname!", false},
		{"<hostname>", false},
		{"# hostname", false},
		{"// hostname", false},
		{"user@hostname", false},
		{"hostname;", false},
		{`"hostname"`, false},
	} {
		actual := SubjectQualifiesForPublicCert(test.host)
		if actual != test.expect {
			t.Errorf("Test %d: Expected SubjectQualifiesForPublicCert(%s)=%v, but got %v",
				i, test.host, test.expect, actual)
		}
	}
}

func TestHostOnly(t *testing.T) {
	for i, test := range []struct {
		input  string
		expect string
	}{
		// hostname without port
		{"example.com", "example.com"},
		// hostname with port
		{"example.com:443", "example.com"},
		// IPv4 without port
		{"1.2.3.4", "1.2.3.4"},
		// IPv4 with port
		{"1.2.3.4:80", "1.2.3.4"},
		// IPv6 without port and without brackets
		{"::1", "::1"},
		// IPv6 with port (brackets required by RFC 7230)
		{"[::1]:80", "::1"},
		// IPv6 without port but with brackets (Go's HTTP server format for host-only)
		{"[::1]", "::1"},
		// full IPv6 without port but with brackets
		{"[2001:db8::1]", "2001:db8::1"},
		// full IPv6 with port
		{"[2001:db8::1]:8080", "2001:db8::1"},
	} {
		actual := hostOnly(test.input)
		if actual != test.expect {
			t.Errorf("Test %d: hostOnly(%q) = %q, want %q", i, test.input, actual, test.expect)
		}
	}
}

func TestMatchWildcard(t *testing.T) {
	for i, test := range []struct {
		subject, wildcard string
		expect            bool
	}{
		{"hostname", "hostname", true},
		{"HOSTNAME", "hostname", true},
		{"hostname", "HOSTNAME", true},
		{"foo.localhost", "foo.localhost", true},
		{"foo.localhost", "bar.localhost", false},
		{"foo.localhost", "*.localhost", true},
		{"bar.localhost", "*.localhost", true},
		{"FOO.LocalHost", "*.localhost", true},
		{"Bar.localhost", "*.LOCALHOST", true},
		{"foo.bar.localhost", "*.localhost", false},
		{".localhost", "*.localhost", false},
		{"foo.localhost", "foo.*", false},
		{"foo.bar.local", "foo.*.local", false},
		{"foo.bar.local", "foo.bar.*", false},
		{"foo.bar.local", "*.bar.local", true},
		{"1.2.3.4.5.6", "*.2.3.4.5.6", true},
		{"1.2.3.4.5.6", "*.*.3.4.5.6", true},
		{"1.2.3.4.5.6", "*.*.*.4.5.6", true},
		{"1.2.3.4.5.6", "*.*.*.*.5.6", true},
		{"1.2.3.4.5.6", "*.*.*.*.*.6", true},
		{"1.2.3.4.5.6", "*.*.*.*.*.*", true},
		{"0.1.2.3.4.5.6", "*.*.*.*.*.*", false},
		{"1.2.3.4", "1.2.3.*", false}, // https://tools.ietf.org/html/rfc2818#section-3.1
		// Bracketed IPv6 subjects (from HTTP Host headers) must match bare IPv6 wildcards.
		{"[::1]", "::1", true},
		{"[2001:db8::1]", "2001:db8::1", true},
		{"[::1]", "::2", false},
	} {
		actual := MatchWildcard(test.subject, test.wildcard)
		if actual != test.expect {
			t.Errorf("Test %d: Expected MatchWildcard(%s, %s)=%v, but got %v",
				i, test.subject, test.wildcard, test.expect, actual)
		}
	}
}

// Regression test for #356. The issuer sets a descriptive CommonName that
// has no relation to the name under which the certificate was saved.
func TestReloadManagedCertificateIgnoresCommonName(t *testing.T) {
	const domain = "example.com"
	cfg, issuer, _, _ := testLocalCacheConfig(t)
	cfg.OCSP.DisableStapling = true
	ctx := t.Context()
	now := time.Now()
	res := testCertResource(issuer, domain)
	_, key, pem := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Some Certificate"},
		DNSNames:     []string{domain},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}, nil, nil)
	res.CertificatePEM = pem
	var err error
	res.PrivateKeyPEM, err = PEMEncodePrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.saveCertResource(ctx, issuer, res); err != nil {
		t.Fatal(err)
	}
	old, err := cfg.CacheManagedCertificate(ctx, domain)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(old.Names, []string{domain}) {
		t.Errorf("cached names = %v, want only %s", old.Names, domain)
	}

	renewed := testIssuedCertResource(t, issuer, domain, now)
	if err := cfg.saveCertResource(ctx, issuer, renewed); err != nil {
		t.Fatal(err)
	}
	fresh, err := cfg.reloadManagedCertificate(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.hash == old.hash {
		t.Fatal("reload returned the old certificate")
	}
}

func TestFillCertFromLeafNames(t *testing.T) {
	for _, tc := range []struct {
		commonName string
		dnsNames   []string
		want       []string
	}{
		{},
		{commonName: "Example.com", want: []string{"example.com"}},
		{commonName: "Some Certificate", dnsNames: []string{"example.com"}, want: []string{"example.com"}},
	} {
		leaf := &x509.Certificate{Subject: pkix.Name{CommonName: tc.commonName}, DNSNames: tc.dnsNames}
		var cert Certificate
		err := fillCertFromLeaf(&cert, tls.Certificate{Certificate: [][]byte{{1}}, Leaf: leaf})
		if (err == nil) != (tc.want != nil) || !reflect.DeepEqual(cert.Names, tc.want) {
			t.Errorf("CommonName %q and SANs %q: got %q (error: %v), want %q", tc.commonName, tc.dnsNames, cert.Names, err, tc.want)
		}
	}
}

func TestCacheUnmanagedCertificateAsReplacement(t *testing.T) {
	const domain = "example.com"
	cfg, issuer, _, _ := testLocalCacheConfig(t)
	cfg.OCSP.DisableStapling = true
	old := testIssuedCertResource(t, issuer, domain, time.Now().Add(-time.Hour))
	if _, err := cfg.CacheUnmanagedCertificatePEMBytes(t.Context(), old.CertificatePEM, old.PrivateKeyPEM, nil); err != nil {
		t.Fatal(err)
	}
	fresh := testIssuedCertResource(t, issuer, domain, time.Now())
	hash, err := cfg.CacheUnmanagedCertificatePEMBytesAsReplacement(t.Context(), fresh.CertificatePEM, fresh.PrivateKeyPEM, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if certs := cfg.certCache.AllMatchingCertificates(domain); len(certs) != 1 || certs[0].hash != hash {
		t.Errorf("expected only the replacement in the cache, got %d certificates", len(certs))
	}
}

// Issuers can add names and sort them. Maintenance must still
// find the certificate under the name that it was obtained for.
func TestManagedCertificateNameOrder(t *testing.T) {
	const domain = "www.example.com"
	cfg, issuer, _, _ := testLocalCacheConfig(t)
	cfg.OCSP.DisableStapling = true
	now := time.Now()
	res := testCertResource(issuer, domain)
	_, key, pem := mustIssueTestCertificate(t, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{"a.example.com", "example.com", domain},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
	}, nil, nil)
	res.CertificatePEM = pem
	var err error
	if res.PrivateKeyPEM, err = PEMEncodePrivateKey(key); err != nil {
		t.Fatal(err)
	}
	if err := cfg.saveCertResource(t.Context(), issuer, res); err != nil {
		t.Fatal(err)
	}
	cert, err := cfg.CacheManagedCertificate(t.Context(), domain)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{domain, "a.example.com", "example.com"}; !reflect.DeepEqual(cert.Names, want) {
		t.Errorf("got names %q, want %q", cert.Names, want)
	}
	if _, err := cfg.managedCertInStorageNeedsRenewal(t.Context(), cert); err != nil {
		t.Errorf("certificate not found in storage: %v", err)
	}
	if _, err := cfg.reloadManagedCertificate(t.Context(), cert); err != nil {
		t.Errorf("reloading certificate: %v", err)
	}
}

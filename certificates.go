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
	"encoding/json"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/crypto/ocsp"
)

// Certificate is a tls.Certificate paired with cached metadata for fast TLS
// handshake selection, renewal scheduling, and multi-chain / MTC support.
type Certificate struct {
	tls.Certificate

	// Names lists the subjects used for certificate lookup (derived from SANs,
	// or CommonName if there are none). For managed certificates, Names[0] is
	// the primary subject under management.
	Names []string

	// Tags are optional, user-provided labels.
	Tags []string

	ocsp *ocsp.Response

	hash      string
	managed   bool
	issuerKey string
	specID    string
	scope     string

	ari acme.RenewalInfo

	// Parsed certificate chain (leaf at index 0 followed by parsed intermediates).
	chain []*x509.Certificate

	// Trust Anchor ID / MTC metadata for the primary chain.
	trustAnchorID     []byte
	trustAnchorGroups [][]byte
	signatureless     bool
	isMTC             bool

	// Loaded alternate chains for the same leaf key (e.g., compact
	// landmark-relative MTC chains).
	alternates []altCertificate

	// Deferred optional alternate URLs awaiting background fetch (HTTP 202).
	pendingAlternates []PendingAlternate
}

type altCertificate struct {
	tlsCert tls.Certificate
	chain   CertificateChain
}

// Empty returns true if cert carries no certificate chain data.
func (cert Certificate) Empty() bool {
	return len(cert.Certificate.Certificate) == 0
}

// Hash returns the BLAKE3 hex checksum of the primary certificate chain's DER bytes.
func (cert Certificate) Hash() string { return cert.hash }

// Managed reports whether this certificate is managed by CertMagic.
func (cert Certificate) Managed() bool { return cert.managed }

// IssuerKey returns the issuer key associated with this managed certificate.
func (cert Certificate) IssuerKey() string { return cert.issuerKey }

// SpecID returns the CertSpec slot identifier ("" for the primary certificate).
func (cert Certificate) SpecID() string { return cert.specID }

// Chain returns the parsed certificate chain (leaf at index 0 followed by any
// parsed intermediates). The caller must not modify the returned slice.
func (cert Certificate) Chain() []*x509.Certificate {
	if len(cert.chain) > 0 {
		return cert.chain
	}
	if cert.Leaf == nil {
		return nil
	}
	chain := make([]*x509.Certificate, 1, max(1, len(cert.Certificate.Certificate)))
	chain[0] = cert.Leaf
	if len(cert.Certificate.Certificate) > 1 {
		for _, der := range cert.Certificate.Certificate[1:] {
			if c, err := x509.ParseCertificate(der); err == nil {
				chain = append(chain, c)
			}
		}
	}
	return chain
}

// IsMTC reports whether this certificate is a Merkle Tree Certificate (either
// carrying a Trust Anchor ID / MTC proof signature or an MTC alternate).
func (cert Certificate) IsMTC() bool {
	return cert.isMTC || len(cert.trustAnchorID) > 0 || len(cert.trustAnchorGroups) > 0 || isMTCLikeCert(cert.Leaf)
}

// TrustAnchorID returns a copy of the primary chain's binary Trust Anchor ID,
// if any (DER RELATIVE-OID contents without tag or length).
func (cert Certificate) TrustAnchorID() []byte {
	return slices.Clone(cert.trustAnchorID)
}

// TrustAnchorGroups returns a copy of the primary chain's binary Trust Anchor
// ID group patterns, if any.
func (cert Certificate) TrustAnchorGroups() [][]byte {
	if len(cert.trustAnchorGroups) == 0 {
		return nil
	}
	out := make([][]byte, len(cert.trustAnchorGroups))
	for i, g := range cert.trustAnchorGroups {
		out[i] = slices.Clone(g)
	}
	return out
}

// Signatureless reports whether the primary chain is a compact signatureless
// (landmark-relative) MTC.
func (cert Certificate) Signatureless() bool { return cert.signatureless }

// Alternates returns the metadata (and PEM chains) of loaded alternate chains
// associated with this certificate.
func (cert Certificate) Alternates() []CertificateChain {
	if len(cert.alternates) == 0 {
		return nil
	}
	out := make([]CertificateChain, len(cert.alternates))
	for i, a := range cert.alternates {
		out[i] = a.chain
	}
	return out
}

// Expired returns true if the certificate has expired.
func (cert Certificate) Expired() bool {
	if cert.Leaf == nil {
		return false
	}
	return time.Now().After(expiresAt(cert.Leaf))
}

// Lifetime returns the duration of the certificate's validity period.
func (cert Certificate) Lifetime() time.Duration {
	if cert.Leaf == nil || cert.Leaf.NotAfter.IsZero() {
		return 0
	}
	return expiresAt(cert.Leaf).Sub(cert.Leaf.NotBefore)
}

// HasTag reports whether cert.Tags contains tag.
func (cert Certificate) HasTag(tag string) bool {
	return slices.Contains(cert.Tags, tag)
}

// NeedsRenewal reports whether cert is due for renewal according to ARI,
// policy's RenewalWindowRatio, or policy's RenewAt callback.
func (cert Certificate) NeedsRenewal(policy *Policy) bool {
	if policy == nil {
		policy = &Policy{}
	}
	return certNeedsRenewal(cert.Chain(), cert.ari, policy, DefaultRenewCheckInterval, nil)
}

// StoredAlternate holds metadata for an alternate chain PEM stored beside the
// primary certificate file.
type StoredAlternate struct {
	ID                string   `json:"id"`
	URL               string   `json:"url,omitempty"`
	TrustAnchorID     []byte   `json:"trust_anchor_id,omitempty"`
	TrustAnchorGroups [][]byte `json:"trust_anchor_groups,omitempty"`
	Signatureless     bool     `json:"signatureless,omitempty"`
}

// PendingAlternate tracks a deferred optional alternate chain URL (HTTP 202).
type PendingAlternate struct {
	URL      string    `json:"url"`
	NextPoll time.Time `json:"next_poll,omitempty"`
}

// CertificateResource associates a certificate with its private key and
// metadata for persistence in storage.
type CertificateResource struct {
	// SANs lists the names covered by the certificate.
	SANs []string `json:"sans,omitempty"`

	// CertificatePEM is the PEM-encoded primary certificate chain.
	CertificatePEM []byte `json:"-"`

	// PrivateKeyPEM is the PEM-encoded leaf private key.
	PrivateKeyPEM []byte `json:"-"`

	// IssuerData holds issuer-specific JSON metadata (e.g., acme.Certificate).
	IssuerData json.RawMessage `json:"issuer_data,omitempty"`

	// TrustAnchorID / TrustAnchorGroups / Signatureless store optional MTC
	// properties for the primary chain.
	TrustAnchorID     []byte   `json:"trust_anchor_id,omitempty"`
	TrustAnchorGroups [][]byte `json:"trust_anchor_groups,omitempty"`
	Signatureless     bool     `json:"signatureless,omitempty"`

	// Alternates indexes additive alternate chain PEM files stored beside the
	// primary certificate.
	Alternates []StoredAlternate `json:"alternates,omitempty"`

	// PendingAlternates lists deferred optional alternate URLs awaiting polling.
	PendingAlternates []PendingAlternate `json:"pending_alternates,omitempty"`

	// SpecID identifies which CertSpec slot produced this resource.
	SpecID string `json:"spec_id,omitempty"`

	issuerKey        string
	loadedAlternates []CertificateChain
}

// NamesKey returns the sorted list of SANs as a single storage-safe key.
func (cr *CertificateResource) NamesKey() string {
	sans := slices.Clone(cr.SANs)
	sort.Strings(sans)
	result := strings.Join(sans, ",")
	if len(result) > 1024 {
		const trunc = "_trunc"
		result = result[:1024-len(trunc)] + trunc
	}
	return result
}

func (certRes CertificateResource) getARI() (*acme.RenewalInfo, error) {
	acmeData, err := certRes.getACMEData()
	if err != nil {
		return nil, err
	}
	return acmeData.RenewalInfo, nil
}

func (certRes CertificateResource) getACMEData() (acme.Certificate, error) {
	if len(certRes.IssuerData) == 0 {
		return acme.Certificate{}, nil
	}
	var acmeCert acme.Certificate
	err := json.Unmarshal(certRes.IssuerData, &acmeCert)
	return acmeCert, err
}

func currentlyInRenewalWindow(notBefore, notAfter time.Time, renewalWindowRatio float64) bool {
	if notAfter.IsZero() {
		return false
	}
	lifetime := notAfter.Sub(notBefore)
	if renewalWindowRatio == 0 {
		renewalWindowRatio = DefaultRenewalWindowRatio
	}
	renewalWindow := time.Duration(float64(lifetime) * renewalWindowRatio)
	renewalWindowStart := notAfter.Add(-renewalWindow)
	return time.Now().After(renewalWindowStart)
}

func expiresAt(cert *x509.Certificate) time.Time {
	if cert == nil {
		return time.Time{}
	}
	return cert.NotAfter.Truncate(time.Second).Add(1 * time.Second)
}

func makeCertificate(certPEMBlock, keyPEMBlock []byte) (Certificate, error) {
	var cert Certificate
	tlsCert, err := tls.X509KeyPair(certPEMBlock, keyPEMBlock)
	if err != nil {
		return cert, err
	}
	if err := fillCertFromLeaf(&cert, tlsCert); err != nil {
		return cert, err
	}
	return cert, nil
}

func fillCertFromLeaf(cert *Certificate, tlsCert tls.Certificate) error {
	if len(tlsCert.Certificate) == 0 {
		return fmt.Errorf("certificate is empty")
	}
	cert.Certificate = tlsCert

	leaf := cert.Certificate.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(tlsCert.Certificate[0])
		if err != nil {
			return err
		}
		cert.Certificate.Leaf = leaf
	}

	chain := make([]*x509.Certificate, 1, len(tlsCert.Certificate))
	chain[0] = leaf
	for _, der := range tlsCert.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			chain = append(chain, c)
		}
	}
	cert.chain = chain
	if isMTCLikeCert(leaf) {
		cert.isMTC = true
	}

	for _, name := range leaf.DNSNames {
		cert.Names = append(cert.Names, strings.ToLower(name))
	}
	for _, ip := range leaf.IPAddresses {
		cert.Names = append(cert.Names, strings.ToLower(ip.String()))
	}
	for _, email := range leaf.EmailAddresses {
		cert.Names = append(cert.Names, strings.ToLower(email))
	}
	for _, u := range leaf.URIs {
		cert.Names = append(cert.Names, u.String())
	}
	if len(cert.Names) == 0 {
		if leaf.Subject.CommonName == "" {
			return fmt.Errorf("certificate has no names")
		}
		cert.Names = []string{strings.ToLower(leaf.Subject.CommonName)}
	}

	cert.hash = hashCertificateChain(cert.Certificate.Certificate)
	return nil
}

// SubjectQualifiesForCert returns true if subj looks like a valid certificate subject.
func SubjectQualifiesForCert(subj string) bool {
	return strings.TrimSpace(subj) != "" &&
		!strings.HasPrefix(subj, ".") &&
		!strings.HasSuffix(subj, ".") &&
		(!strings.Contains(subj, "*") || strings.HasPrefix(subj, "*.") || subj == "*") &&
		!strings.ContainsAny(subj, "()[]{}<> \t\n\"\\!@#$%^&|;'+=")
}

// SubjectQualifiesForPublicCert returns true if subj appears eligible for a
// public CA certificate.
func SubjectQualifiesForPublicCert(subj string) bool {
	return SubjectQualifiesForCert(subj) &&
		!SubjectIsInternal(subj) &&
		(!strings.Contains(subj, "*") ||
			(strings.Count(subj, "*") == 1 &&
				strings.Count(subj, ".") > 1 &&
				len(subj) > 2 &&
				strings.HasPrefix(subj, "*.")))
}

// SubjectIsIP returns true if subj is an IP address.
func SubjectIsIP(subj string) bool {
	return net.ParseIP(subj) != nil
}

// SubjectIsInternal returns true if subj is an internal-facing hostname or address.
func SubjectIsInternal(subj string) bool {
	subj = strings.ToLower(strings.TrimSuffix(hostOnly(subj), "."))
	return subj == "localhost" ||
		strings.HasSuffix(subj, ".localhost") ||
		strings.HasSuffix(subj, ".local") ||
		strings.HasSuffix(subj, ".internal") ||
		strings.HasSuffix(subj, ".home.arpa") ||
		isInternalIP(subj)
}

func isInternalIP(addr string) bool {
	privateNetworks := []string{
		"127.0.0.0/8",
		"0.0.0.0/16",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"::1/7",
		"fe80::/10",
		"fc00::/7",
	}
	host := hostOnly(addr)
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, privateNetwork := range privateNetworks {
		_, ipnet, _ := net.ParseCIDR(privateNetwork)
		if ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

func hostOnly(hostport string) string {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		if len(hostport) > 1 && hostport[0] == '[' && hostport[len(hostport)-1] == ']' {
			return hostport[1 : len(hostport)-1]
		}
		return hostport
	}
	return host
}

func normalizedName(serverName string) string {
	return strings.ToLower(strings.TrimSpace(serverName))
}

// MatchWildcard returns true if subject matches wildcard per RFC 6125 rules.
func MatchWildcard(subject, wildcard string) bool {
	subject = hostOnly(subject)
	subject, wildcard = strings.ToLower(subject), strings.ToLower(wildcard)
	if subject == wildcard {
		return true
	}
	if !strings.Contains(wildcard, "*") {
		return false
	}
	labels := strings.Split(subject, ".")
	for i := range labels {
		if labels[i] == "" {
			continue
		}
		labels[i] = "*"
		candidate := strings.Join(labels, ".")
		if candidate == wildcard {
			return true
		}
	}
	return false
}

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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/zeebo/blake3"
	"golang.org/x/net/idna"
)

// KeyGenerator can generate a private key.
type KeyGenerator interface {
	// GenerateKey generates a private key. The returned
	// PrivateKey must be able to expose its associated
	// public key (typically implementing crypto.Signer).
	GenerateKey() (crypto.PrivateKey, error)
}

// PEMEncodePrivateKey marshals a private key into a PEM-encoded PKCS#8 block.
// The private key must be one of *ecdsa.PrivateKey, *rsa.PrivateKey,
// ed25519.PrivateKey, or *mldsa.PrivateKey.
func PEMEncodePrivateKey(key crypto.PrivateKey) ([]byte, error) {
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	pemKey := pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}
	return pem.EncodeToMemory(&pemKey), nil
}

// PEMDecodePrivateKey loads a PEM-encoded ECC, RSA, Ed25519, or ML-DSA
// private key from keyPEMBytes.
func PEMDecodePrivateKey(keyPEMBytes []byte) (crypto.Signer, error) {
	keyBlockDER, _ := pem.Decode(keyPEMBytes)
	if keyBlockDER == nil {
		return nil, fmt.Errorf("failed to decode PEM block containing private key")
	}

	if keyBlockDER.Type != "PRIVATE KEY" && !strings.HasSuffix(keyBlockDER.Type, " PRIVATE KEY") {
		return nil, fmt.Errorf("unknown PEM header %q", keyBlockDER.Type)
	}

	if key, err := x509.ParsePKCS1PrivateKey(keyBlockDER.Bytes); err == nil {
		return key, nil
	}

	if key, err := x509.ParsePKCS8PrivateKey(keyBlockDER.Bytes); err == nil {
		switch key := key.(type) {
		case *rsa.PrivateKey, *ecdsa.PrivateKey, ed25519.PrivateKey, *mldsa.PrivateKey:
			return key.(crypto.Signer), nil
		default:
			return nil, fmt.Errorf("found unknown private key type in PKCS#8 wrapping: %T", key)
		}
	}

	if key, err := x509.ParseECPrivateKey(keyBlockDER.Bytes); err == nil {
		return key, nil
	}

	return nil, fmt.Errorf("unknown private key type")
}

// parseCertsFromPEMBundle parses a certificate bundle from top to bottom and returns
// a slice of x509 certificates. This function will error if no certificates are found.
func parseCertsFromPEMBundle(bundle []byte) ([]*x509.Certificate, error) {
	var certificates []*x509.Certificate
	var certDERBlock *pem.Block
	for {
		certDERBlock, bundle = pem.Decode(bundle)
		if certDERBlock == nil {
			break
		}
		if certDERBlock.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(certDERBlock.Bytes)
			if err != nil {
				return nil, err
			}
			certificates = append(certificates, cert)
		}
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("no certificates found in bundle")
	}
	return certificates, nil
}

// fastHash hashes input using FNV-1a 32-bit and returns a hex-encoded string.
// Do not use this for cryptographic purposes.
func fastHash(input []byte) string {
	h := fnv.New32a()
	h.Write(input)
	return fmt.Sprintf("%x", h.Sum32())
}

// hashCertificateChain computes the BLAKE3 hash of certChain (a slice of DER-encoded
// certificates) and returns its hex encoding.
func hashCertificateChain(certChain [][]byte) string {
	h := blake3.New()
	for _, certInChain := range certChain {
		h.Write(certInChain)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// namesFromCSR extracts all requested identifiers from csr.
func namesFromCSR(csr *x509.CertificateRequest) []string {
	var nameSet []string
	if csr.Subject.CommonName != "" {
		nameSet = append(nameSet, csr.Subject.CommonName)
	}
	nameSet = append(nameSet, csr.DNSNames...)
	nameSet = append(nameSet, csr.EmailAddresses...)
	for _, v := range csr.IPAddresses {
		nameSet = append(nameSet, v.String())
	}
	for _, v := range csr.URIs {
		nameSet = append(nameSet, v.String())
	}
	return nameSet
}

// BuildCSRTemplate constructs a standard x509.CertificateRequest template
// populated with SANs for identifiers (converting DNS identifiers to ASCII
// punycode). Issuers with custom CSR requirements (such as setting CommonName
// or custom extensions) can start from this template and call [SignCSR].
func BuildCSRTemplate(identifiers []string) (*x509.CertificateRequest, error) {
	csrTemplate := new(x509.CertificateRequest)
	for _, name := range identifiers {
		normalized, err := idna.ToASCII(name)
		if err != nil {
			return nil, fmt.Errorf("converting identifier %q to ASCII: %w", name, err)
		}
		if ip := net.ParseIP(normalized); ip != nil {
			csrTemplate.IPAddresses = append(csrTemplate.IPAddresses, ip)
		} else if strings.Contains(normalized, "@") {
			csrTemplate.EmailAddresses = append(csrTemplate.EmailAddresses, normalized)
		} else if u, err := url.Parse(normalized); err == nil && strings.Contains(normalized, "/") {
			csrTemplate.URIs = append(csrTemplate.URIs, u)
		} else {
			csrTemplate.DNSNames = append(csrTemplate.DNSNames, normalized)
		}
	}
	return csrTemplate, nil
}

// SignCSR signs csrTemplate with privateKey and returns the parsed CSR.
func SignCSR(csrTemplate *x509.CertificateRequest, privateKey crypto.PrivateKey) (*x509.CertificateRequest, error) {
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTemplate, privateKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificateRequest(csrDER)
}

// GenerateCSR builds and signs a standard SAN CSR for identifiers.
func GenerateCSR(privateKey crypto.PrivateKey, identifiers []string) (*x509.CertificateRequest, error) {
	tmpl, err := BuildCSRTemplate(identifiers)
	if err != nil {
		return nil, err
	}
	return SignCSR(tmpl, privateKey)
}

// ValidateIssuedCertificate checks that issued contains a valid certificate
// matching keyPEM and covering every requested SAN in csr. Any included
// alternate chains are also verified to match keyPEM and be structurally valid.
func ValidateIssuedCertificate(issued *IssuedCertificate, keyPEM []byte, csr *x509.CertificateRequest) error {
	if issued == nil {
		return errors.New("issuer returned no certificate")
	}
	if err := validateCertificateChainPEM(issued.Chain.ChainPEM, keyPEM, csr); err != nil {
		return err
	}
	for i, alt := range issued.Alternates {
		if err := validateCertificateChainPEM(alt.ChainPEM, keyPEM, csr); err != nil {
			return fmt.Errorf("alternate chain %d: %w", i, err)
		}
	}
	return nil
}

func validateCertificateChainPEM(chainPEM, keyPEM []byte, csr *x509.CertificateRequest) error {
	pair, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("invalid issued certificate or key pair: %v", err)
	}
	leaf := pair.Leaf
	if leaf == nil { // when using GODEBUG=x509keypairleaf=0
		leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return fmt.Errorf("parsing issued certificate: %v", err)
		}
	}
	// X509KeyPair only checks the leaf. Ensure the rest of the chain is valid
	// ASN.1 Certificate structures without rejecting private CAs Go won't parse
	// (e.g., negative serial numbers).
	for i, der := range pair.Certificate[1:] {
		var cert struct{ TBS, SignatureAlgorithm, Signature asn1.RawValue }
		if rest, err := asn1.Unmarshal(der, &cert); err != nil || len(rest) > 0 {
			return fmt.Errorf("malformed issued certificate at chain index %d: %v", i+1, err)
		}
	}
	if csr == nil {
		return nil
	}
	for _, name := range csr.DNSNames {
		if err := leaf.VerifyHostname(name); err != nil {
			return fmt.Errorf("issued certificate does not cover requested DNS name: %v", err)
		}
	}
	for _, ip := range csr.IPAddresses {
		if err := leaf.VerifyHostname(ip.String()); err != nil {
			return fmt.Errorf("issued certificate does not cover requested IP: %v", err)
		}
	}
	for _, email := range csr.EmailAddresses {
		if !slices.ContainsFunc(leaf.EmailAddresses, func(e string) bool { return strings.EqualFold(e, email) }) {
			return fmt.Errorf("issued certificate does not cover email %q", email)
		}
	}
	for _, uri := range csr.URIs {
		if !slices.ContainsFunc(leaf.URIs, func(u *url.URL) bool { return u.String() == uri.String() }) {
			return fmt.Errorf("issued certificate does not cover URI %q", uri)
		}
	}
	return nil
}

// StandardKeyGenerator is the standard, in-memory key source
// that uses crypto/rand.
type StandardKeyGenerator struct {
	// The type of keys to generate. Empty defaults to P384.
	KeyType KeyType
}

// GenerateKey generates a new private key according to kg.KeyType.
func (kg StandardKeyGenerator) GenerateKey() (crypto.PrivateKey, error) {
	switch kg.KeyType {
	case ED25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case P256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "", P384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case P521:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case RSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case RSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case RSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	case RSA8192:
		return rsa.GenerateKey(rand.Reader, 8192)
	case MLDSA44:
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unrecognized or unsupported key type: %s", kg.KeyType)
	}
}

// keyMatchesSource reports whether priv matches the key type configured on ks.
// If ks is nil or not a StandardKeyGenerator, it returns true because we cannot
// inspect what key type a custom generator produces.
func keyMatchesSource(priv crypto.PrivateKey, ks KeyGenerator) bool {
	var kt KeyType
	switch g := ks.(type) {
	case StandardKeyGenerator:
		kt = g.KeyType
	case *StandardKeyGenerator:
		if g == nil {
			return true
		}
		kt = g.KeyType
	default:
		return true
	}
	return keyMatchesKeyType(priv, kt)
}

func keyMatchesKeyType(priv crypto.PrivateKey, kt KeyType) bool {
	switch kt {
	case ED25519:
		_, ok := priv.(ed25519.PrivateKey)
		return ok
	case P256:
		k, ok := priv.(*ecdsa.PrivateKey)
		return ok && k.Curve == elliptic.P256()
	case "", P384:
		k, ok := priv.(*ecdsa.PrivateKey)
		return ok && k.Curve == elliptic.P384()
	case P521:
		k, ok := priv.(*ecdsa.PrivateKey)
		return ok && k.Curve == elliptic.P521()
	case RSA2048:
		k, ok := priv.(*rsa.PrivateKey)
		return ok && k.N.BitLen() == 2048
	case RSA3072:
		k, ok := priv.(*rsa.PrivateKey)
		return ok && k.N.BitLen() == 3072
	case RSA4096:
		k, ok := priv.(*rsa.PrivateKey)
		return ok && k.N.BitLen() == 4096
	case RSA8192:
		k, ok := priv.(*rsa.PrivateKey)
		return ok && k.N.BitLen() == 8192
	case MLDSA44:
		k, ok := priv.(*mldsa.PrivateKey)
		return ok && k.PublicKey().Parameters() == mldsa.MLDSA44()
	case MLDSA65:
		k, ok := priv.(*mldsa.PrivateKey)
		return ok && k.PublicKey().Parameters() == mldsa.MLDSA65()
	case MLDSA87:
		k, ok := priv.(*mldsa.PrivateKey)
		return ok && k.PublicKey().Parameters() == mldsa.MLDSA87()
	default:
		return false
	}
}

// keyStrengthScore ranks public key algorithms for default TLS certificate
// selection (higher is preferred among client-supported, unexpired candidates).
func keyStrengthScore(pub crypto.PublicKey) int {
	switch k := pub.(type) {
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA87():
			return 330
		case mldsa.MLDSA65():
			return 320
		case mldsa.MLDSA44():
			return 310
		default:
			return 300
		}
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P521():
			return 230
		case elliptic.P384():
			return 220
		case elliptic.P256():
			return 120
		default:
			return 100
		}
	case *rsa.PublicKey:
		if k.N.BitLen() >= 3072 {
			return 210
		}
		return 110
	case ed25519.PublicKey:
		return 130
	default:
		return 100
	}
}

// idAlgMTCProof is id-alg-mtcProof from draft-ietf-plants-merkle-tree-certs-09.
var idAlgMTCProof = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 67}

// isMTCLikeCert detects a Merkle Tree Certificate from its X.509 structure
// (e.g., for unmanaged certificates or before ACME trust-anchor metadata is
// inspected): per draft-ietf-plants-merkle-tree-certs-09, MTCs use the
// id-alg-mtcProof signature algorithm OID (1.3.6.1.5.5.7.6.67) and/or carry
// a RELATIVE-OID attribute in the Issuer DN (ASN.1 tag 13) with an unrecognized
// signature algorithm.
func isMTCLikeCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if len(cert.RawSignatureAlgorithm) > 0 {
		var alg pkix.AlgorithmIdentifier
		if rest, err := asn1.Unmarshal(cert.RawSignatureAlgorithm, &alg); err == nil && len(rest) == 0 && alg.Algorithm.Equal(idAlgMTCProof) {
			return true
		}
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return false
	}
	for _, atv := range cert.Issuer.Names {
		if raw, ok := atv.Value.(asn1.RawValue); ok && raw.Class == asn1.ClassUniversal && raw.Tag == 13 {
			return true
		}
	}
	return false
}

// DefaultKeyGenerator is the default key source (ECDSA P-384).
var DefaultKeyGenerator = StandardKeyGenerator{KeyType: P384}

// KeyType enumerates the known/supported key types.
type KeyType string

// Constants for all key types supported by StandardKeyGenerator.
const (
	ED25519 = KeyType("ed25519")
	P256    = KeyType("p256")
	P384    = KeyType("p384")
	P521    = KeyType("p521")
	RSA2048 = KeyType("rsa2048")
	RSA3072 = KeyType("rsa3072")
	RSA4096 = KeyType("rsa4096")
	RSA8192 = KeyType("rsa8192")

	// Post-quantum ML-DSA key types (FIPS 204).
	MLDSA44 = KeyType("mldsa44")
	MLDSA65 = KeyType("mldsa65")
	MLDSA87 = KeyType("mldsa87")
)

var supportedKeyTypes = []KeyType{
	ED25519,
	P256,
	P384,
	P521,
	RSA2048,
	RSA3072,
	RSA4096,
	RSA8192,
	MLDSA44,
	MLDSA65,
	MLDSA87,
}

// SupportedKeyTypes returns a fresh slice of all key types supported by
// [StandardKeyGenerator].
func SupportedKeyTypes() []KeyType {
	out := make([]KeyType, len(supportedKeyTypes))
	copy(out, supportedKeyTypes)
	return out
}

// ParseKeyType parses a key type name (case-insensitive, trimming whitespace
// and optional hyphens/underscores, e.g. "p384", "P-384", "ml-dsa-44",
// "mldsa44", "rsa2048") into a canonical [KeyType].
func ParseKeyType(s string) (KeyType, error) {
	norm := strings.ToLower(strings.TrimSpace(s))
	norm = strings.NewReplacer("-", "", "_", "").Replace(norm)
	switch norm {
	case "ed25519":
		return ED25519, nil
	case "p256", "ecdsap256":
		return P256, nil
	case "p384", "ecdsap384":
		return P384, nil
	case "p521", "ecdsap521":
		return P521, nil
	case "rsa2048":
		return RSA2048, nil
	case "rsa3072":
		return RSA3072, nil
	case "rsa4096":
		return RSA4096, nil
	case "rsa8192":
		return RSA8192, nil
	case "mldsa44":
		return MLDSA44, nil
	case "mldsa65":
		return MLDSA65, nil
	case "mldsa87":
		return MLDSA87, nil
	default:
		return "", fmt.Errorf("unrecognized key type %q", s)
	}
}

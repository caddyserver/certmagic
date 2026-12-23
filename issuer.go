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
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"

	"github.com/mholt/acmez/v3/acme"
)

// Issuer is a type that can issue certificates.
type Issuer interface {
	// IssuerKey returns a string that uniquely identifies this particular
	// configuration of the Issuer (for example, CA endpoint plus ACME profile)
	// so certificates from distinct configurations do not overwrite one another
	// in storage.
	IssuerKey() string

	// Issue obtains a certificate for req. It must honor context cancellation.
	Issue(ctx context.Context, req IssueRequest) (*IssuedCertificate, error)
}

// IssuerEnv carries the runtime dependencies injected by [Manager] into
// issuer operations, eliminating circular pointers between issuers and managers.
type IssuerEnv struct {
	// Storage is the authoritative storage backend for accounts, distributed
	// challenges, and locks.
	Storage Storage

	// Challenges is the in-process challenge registry shared across the
	// Manager (and optionally across multiple Managers in the same process).
	Challenges *ChallengeRegistry

	// Logger is the structured logger for issuer operations.
	Logger *slog.Logger

	// DisableARI reports whether ACME Renewal Information is disabled.
	DisableARI bool

	// TLSConfig optionally returns a tls.Config capable of answering
	// TLS-ALPN-01 challenges (used when starting a standalone TLS-ALPN
	// challenge listener).
	TLSConfig func() *tls.Config

	// internal manager-scoped runtime helpers (safe when nil for standalone calls)
	locks        *lockTracker
	rateLimiters *rateLimiterRegistry
	discovered   *emailCache
}

// LoggerOrDefault returns env.Logger if non-nil, otherwise [slog.Default].
func (env IssuerEnv) LoggerOrDefault() *slog.Logger {
	if env.Logger != nil {
		return env.Logger
	}
	return slog.Default()
}

// AcquireLock acquires a distributed lock on storage and tracks it on env's
// Manager (if any) so [Manager.Close] can release it on shutdown.
func (env IssuerEnv) AcquireLock(ctx context.Context, storage Storage, lockKey string) error {
	return env.locks.acquire(ctx, storage, lockKey)
}

// TryAcquireLock attempts a non-blocking lock on storage (which must implement
// [TryLocker]) and tracks it on env's Manager if acquired.
func (env IssuerEnv) TryAcquireLock(ctx context.Context, storage Storage, lockKey string) (bool, error) {
	return env.locks.tryAcquire(ctx, storage, lockKey)
}

// ReleaseLock releases a previously acquired distributed lock on storage.
func (env IssuerEnv) ReleaseLock(ctx context.Context, storage Storage, lockKey string) error {
	return env.locks.release(ctx, storage, lockKey)
}

// IssueRequest describes a single certificate issuance or renewal request.
type IssueRequest struct {
	// Identifiers are the requested certificate subjects (SANs).
	Identifiers []string

	// PrivateKey is the leaf private key for the certificate. Issuers with
	// non-standard CSR requirements (e.g., ZeroSSL's CommonName requirement)
	// can build and sign a custom CSR directly from Identifiers and PrivateKey.
	PrivateKey crypto.Signer

	// CSR is a pre-built, signed standard SAN certificate signing request
	// matching Identifiers and PrivateKey.
	CSR *x509.CertificateRequest

	// Replaces, if non-nil, is the predecessor leaf certificate being renewed
	// (used for ACME Renewal Information replacement).
	Replaces *x509.Certificate

	// ReplacesCA and ReplacesAccount identify the CA directory and ACME account
	// that issued Replaces, so ACME issuers only send ARI replaces when the
	// replacement targets the same CA (and account, when recorded).
	ReplacesCA      string
	ReplacesAccount string

	// Attempt is the 0-based retry attempt counter (0 means initial attempt).
	Attempt int

	// Interactive indicates whether a human administrator is present (e.g., for
	// stdin prompts during foreground CLI invocations).
	Interactive bool

	// Env provides Storage, Challenges, Logger, and lock tracking.
	Env IssuerEnv
}

// CertificateChain represents a single PEM-encoded certificate chain along with
// optional Trust Anchor ID metadata (draft-ietf-tls-trust-anchor-ids / MTC).
type CertificateChain struct {
	// ChainPEM is the PEM-encoded certificate chain, end-entity first.
	ChainPEM []byte `json:"-"`

	// URL is the issuer's download URL for this chain, if applicable.
	URL string `json:"url,omitempty"`

	// TrustAnchorID is the binary trust anchor ID advertised for this chain
	// (DER RELATIVE-OID contents, without tag or length).
	TrustAnchorID []byte `json:"trust_anchor_id,omitempty"`

	// TrustAnchorGroups contains binary trust anchor ID patterns for this chain.
	TrustAnchorGroups [][]byte `json:"trust_anchor_groups,omitempty"`

	// Signatureless marks a compact landmark-relative MTC chain fetched as an
	// optional alternate (preferred over standalone MTCs when TAI matches).
	Signatureless bool `json:"signatureless,omitempty"`
}

// IssuedCertificate represents a certificate (and any alternate chains) returned
// by an [Issuer].
type IssuedCertificate struct {
	// Chain is the primary certificate chain to deploy immediately.
	Chain CertificateChain

	// Alternates holds additional chains already fetched for the same leaf key
	// (optional).
	Alternates []CertificateChain

	// OptionalAlternates holds URLs for deferred alternate chains (such as
	// landmark-relative / signatureless MTCs per draft-ietf-plants-merkle-tree-certs)
	// that should be polled asynchronously in the background.
	OptionalAlternates []string

	// Metadata is issuer-specific JSON-serializable metadata stored alongside
	// the certificate.
	Metadata any
}

// IssuerUnwrapper may be implemented by wrapper issuers (such as Caddy's
// caddytls.ACMEIssuer) so CertMagic can discover optional capabilities without
// asserting concrete issuer struct types.
type IssuerUnwrapper interface {
	Unwrap() Issuer
}

// IssuerAs finds the first issuer in iss's Unwrap chain that implements T.
// CertMagic uses this everywhere instead of asserting concrete types like
// *ACMEIssuer, ensuring wrapped issuers work seamlessly for ARI, PreCheck,
// Revoke, HTTP challenges, TLS-ALPN key sources, alternate chains, and MTCs.
func IssuerAs[T any](iss Issuer) (T, bool) {
	var zero T
	cur := iss
	for range 32 {
		if cur == nil {
			return zero, false
		}
		if match, ok := cur.(T); ok {
			return match, true
		}
		u, ok := cur.(IssuerUnwrapper)
		if !ok {
			return zero, false
		}
		next := u.Unwrap()
		if next == cur {
			return zero, false
		}
		cur = next
	}
	return zero, false
}

// PreChecker can be optionally implemented by Issuers to validate subjects and
// prepare state before Issue is called.
type PreChecker interface {
	PreCheck(ctx context.Context, env IssuerEnv, names []string, interactive bool) error
}

// Revoker can revoke certificates. Reason codes are defined by RFC 5280 §5.3.1
// and available as constants in acmez/v3/acme.
type Revoker interface {
	Revoke(ctx context.Context, env IssuerEnv, cert CertificateResource, reason int) error
}

// RenewalInfoGetter can fetch ACME Renewal Information (RFC 9773) for a certificate.
type RenewalInfoGetter interface {
	GetRenewalInfo(ctx context.Context, env IssuerEnv, cert Certificate) (acme.RenewalInfo, error)
}

// AlternateChainFetcher can asynchronously fetch a deferred optional alternate
// certificate chain (e.g., landmark-relative MTCs returning HTTP 202
// *acme.CertificatePendingError until ready).
type AlternateChainFetcher interface {
	FetchAlternateChain(ctx context.Context, env IssuerEnv, cert Certificate, altURL string) ([]CertificateChain, error)
}

// HTTPChallengeHandler can answer incoming HTTP challenge or domain validation
// requests (e.g., ACME HTTP-01 or ZeroSSL HTTP validation). Returning true
// indicates the response was written; returning false lets the request fall
// through to the application handler.
type HTTPChallengeHandler interface {
	HandleHTTPChallenge(w http.ResponseWriter, r *http.Request, env IssuerEnv) bool
}

// TLSALPNKeySourceProvider can supply a custom KeyGenerator for distributed
// TLS-ALPN-01 challenge certificate signing (e.g., ML-DSA TLS-ALPN certs).
type TLSALPNKeySourceProvider interface {
	TLSALPNKeySource() KeyGenerator
}

// MTCCompanionProvider can be implemented by an Issuer (such as ACMEIssuer) to
// synthesize an opportunistic Merkle Tree Certificate companion issuer when
// Policy.PQC is set to PQCPreferred.
type MTCCompanionProvider interface {
	MTCCompanion(ctx context.Context, env IssuerEnv) (Issuer, KeyType, bool)
}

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
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Policy is a pure-data configuration describing how certificates for a subject
// (or set of subjects) should be obtained, renewed, stored, and selected.
//
// Its zero value is ready to use with sensible defaults: ECDSA P-384 keys and
// a standard Let's Encrypt ACMEIssuer.
type Policy struct {
	// Primary certificate issuers, tried in order (or per IssuerPolicy).
	// If empty, defaults to a standard Let's Encrypt ACMEIssuer.
	Issuers []Issuer

	// KeyType is a shorthand for StandardKeyGenerator{KeyType: ...} for the
	// primary certificate. Defaults to P384 when both KeyType and KeySource
	// are unset.
	KeyType KeyType

	// KeySource overrides KeyType when custom key generation is needed
	// (for example, an HSM or KMS signer).
	KeySource KeyGenerator

	// IssuerPolicy controls how Issuers are tried (default: UseFirstIssuer).
	IssuerPolicy IssuerPolicy

	// PQC controls automatic post-quantum / Merkle Tree Certificate (MTC)
	// management alongside the primary certificate. For 99% of deployments,
	// setting PQC: PQCPreferred is the only configuration needed for dual
	// classical + MTC serving without managing CertSpec slots manually.
	PQC PQCMode

	// AdditionalCerts optionally defines extra certificate variants to manage
	// concurrently for the same subject (for example, cross-CA GTS MTC + LE
	// classical, or dual RSA-2048 + ECDSA P-384). Unset Issuers, IssuerPolicy,
	// and KeySource fields inherit from Policy. Most users do not need this.
	AdditionalCerts []CertSpec

	// Optional per-policy Storage and LocalCache overrides. When nil, the
	// Manager's Storage and LocalCache are used.
	Storage    Storage
	LocalCache Storage

	// RenewalWindowRatio is the fraction of a certificate's lifetime at the
	// end of its validity period during which it should be renewed.
	// Zero uses DefaultRenewalWindowRatio (1/3).
	RenewalWindowRatio float64

	// RenewAt optionally schedules early renewal for a certificate. It receives
	// the parsed certificate chain (leaf at index 0 followed by parsed
	// intermediates). Return a stable absolute time, or the zero time for
	// normal renewal.
	RenewAt func(chain []*x509.Certificate) time.Time

	// ReusePrivateKeys reuses an existing private key in storage as long as it
	// matches the configured KeySource (for StandardKeyGenerator). When false
	// (default), a fresh private key is generated for every certificate.
	ReusePrivateKeys bool

	// LoadFirstUsableCert stops checking failover issuers on storage load once
	// one holds a usable certificate that does not need renewal.
	LoadFirstUsableCert bool

	// DefaultServerName specifies a server name to use when ClientHello.ServerName
	// is empty and no IP certificate matches.
	DefaultServerName string

	// FallbackServerName specifies a server name to try if ClientHello.ServerName
	// matches no available certificate.
	FallbackServerName string

	// OnDemand enables on-demand TLS when non-nil, deferring certificate
	// loading/obtaining/renewal to TLS handshakes.
	OnDemand *OnDemandPolicy

	// CertSelection overrides DefaultCertificateSelector for choosing a
	// certificate during TLS handshakes.
	CertSelection CertificateSelector

	// SubjectTransformer optionally transforms subjects before loading or
	// issuing (e.g., mapping subdomains to a wildcard).
	SubjectTransformer func(ctx context.Context, subject string) string

	// OnEvent receives typed lifecycle events synchronously.
	OnEvent EventHandler

	// ShouldEmit optionally filters which EventKinds are worth constructing
	// and passing to OnEvent (useful on the TLS handshake hot path).
	ShouldEmit func(kind EventKind) bool

	// OCSP configures optional/passive OCSP stapling. Automatically skipped
	// for MTCs and short-lived certificates (< 7 days).
	OCSP OCSPConfig

	// DisableARI disables ACME Renewal Information fetching and scheduling.
	DisableARI bool

	// DisableStorageCheck skips the storage read/write self-test before issuance.
	DisableStorageCheck bool
}

// PQCMode controls automatic post-quantum / MTC companion certificate management.
type PQCMode int

const (
	// PQCDisabled manages only the primary certificate (and any explicit
	// AdditionalCerts).
	PQCDisabled PQCMode = iota

	// PQCPreferred automatically manages an opportunistic ML-DSA Merkle Tree
	// Certificate alongside the primary classical certificate whenever a
	// configured issuer advertises MTC support (e.g., Let's Encrypt
	// "mtcshortlived"). Failure to obtain or renew the MTC never fails the
	// subject as long as the primary certificate is healthy, and the MTC is
	// served only to clients that advertise a matching Trust Anchor ID.
	PQCPreferred
)

// CertSpec describes an additional certificate variant to manage concurrently
// for a subject alongside Policy's primary certificate.
type CertSpec struct {
	// ID distinguishes this variant from the primary certificate ("") and other
	// variants for the same subject (e.g., "mtc", "rsa").
	ID string

	// KeyType is a shorthand for StandardKeyGenerator{KeyType: ...}.
	KeyType KeyType

	// KeySource overrides KeyType for this variant.
	KeySource KeyGenerator

	// Issuers overrides Policy.Issuers for this variant (inherits if empty).
	Issuers []Issuer

	// IssuerPolicy overrides Policy.IssuerPolicy for this variant.
	IssuerPolicy IssuerPolicy

	// Optional marks this variant as best-effort: failures to obtain or renew
	// are logged and emitted via EventCertFailed without failing Manage/Obtain
	// as long as required variants succeed.
	Optional bool
}

// resolvedCertSpec is the normalized internal representation of a primary or
// additional certificate slot derived from a Policy.
type resolvedCertSpec struct {
	id           string
	keySource    KeyGenerator
	issuers      []Issuer
	issuerPolicy IssuerPolicy
	optional     bool
}

func (p *Policy) keySourceFor(kt KeyType, ks KeyGenerator) KeyGenerator {
	if ks != nil {
		return ks
	}
	if kt != "" {
		return StandardKeyGenerator{KeyType: kt}
	}
	if p.KeySource != nil {
		return p.KeySource
	}
	if p.KeyType != "" {
		return StandardKeyGenerator{KeyType: p.KeyType}
	}
	return DefaultKeyGenerator
}

func (p *Policy) renewalWindowRatio() float64 {
	if p.RenewalWindowRatio == 0 {
		return DefaultRenewalWindowRatio
	}
	return p.RenewalWindowRatio
}

// OnDemandPolicy configures on-demand TLS (loading, obtaining, and renewing
// certificates lazily during TLS handshakes).
type OnDemandPolicy struct {
	// DecisionFunc decides whether a certificate may be obtained or renewed
	// for name (given in ASCII punycode). Returning an error denies the
	// request; return or wrap ErrCertDenied to distinguish an explicit policy
	// denial from an evaluation error.
	DecisionFunc func(ctx context.Context, name string) error

	// Providers supply externally-managed certificates during TLS handshakes
	// before storage lookup or on-demand issuance runs.
	Providers []CertificateProvider

	allowMu       sync.RWMutex
	hostAllowlist map[string]struct{}
}

func (od *OnDemandPolicy) allowHost(name string) {
	od.allowMu.Lock()
	if od.hostAllowlist == nil {
		od.hostAllowlist = make(map[string]struct{})
	}
	od.hostAllowlist[name] = struct{}{}
	od.allowMu.Unlock()
}

func (od *OnDemandPolicy) checkAllowlist(name string) bool {
	od.allowMu.RLock()
	defer od.allowMu.RUnlock()
	if len(od.hostAllowlist) == 0 {
		return true
	}
	_, ok := od.hostAllowlist[name]
	return ok
}

// CertificateProvider supplies externally-managed certificates on demand
// during TLS handshakes (for example, Tailscale or a custom secret store).
// Returning (nil, nil) indicates the provider has no certificate for this
// handshake and allows CertMagic to continue to the next provider or issuer.
type CertificateProvider interface {
	GetCertificate(ctx context.Context, hello *tls.ClientHelloInfo) (*tls.Certificate, error)
}

// CertificateSelector chooses a certificate to complete a TLS handshake from
// a set of candidate certificates.
type CertificateSelector interface {
	SelectCertificate(*tls.ClientHelloInfo, []Certificate) (Certificate, error)
}

// IssuerPolicy enumerates how to choose which issuer to try first.
type IssuerPolicy string

const (
	// UseFirstIssuer tries issuers in configured order.
	UseFirstIssuer IssuerPolicy = "first"

	// UseFirstRandomIssuer shuffles issuers before trying them.
	UseFirstRandomIssuer IssuerPolicy = "first_random"
)

// OCSPConfig configures how OCSP stapling is handled.
type OCSPConfig struct {
	// DisableStapling turns off OCSP stapling.
	DisableStapling bool

	// ResponderOverrides maps OCSP responder URLs to replacement URLs
	// (mapping to "" disables querying that responder).
	ResponderOverrides map[string]string

	// HTTPProxy optionally sets a proxy for OCSP requests.
	HTTPProxy func(*http.Request) (*url.URL, error)

	// HTTPClient optionally overrides the HTTP client used for OCSP requests.
	HTTPClient *http.Client
}

// SubjectIssuer pairs a subject name with an optional IssuerKey and SpecID
// for targeted removal via [Manager.RemoveManaged].
type SubjectIssuer struct {
	Subject   string
	IssuerKey string
	SpecID    string
}

// ManageOption configures a call to [Manager.Manage].
type ManageOption func(*manageOptions)

type manageOptions struct {
	async bool
}

// WithAsync runs certificate loading, obtaining, and renewal in the background.
func WithAsync() ManageOption {
	return func(o *manageOptions) { o.async = true }
}

// ObtainOption configures a call to [Manager.Obtain].
type ObtainOption func(*obtainOptions)

type obtainOptions struct {
	async       bool
	interactive bool
	specID      string
	hasSpecID   bool
}

// WithObtainAsync runs issuance with background retry/backoff and no stdin prompts.
func WithObtainAsync() ObtainOption {
	return func(o *obtainOptions) { o.async = true }
}

// WithInteractive allows stdin prompts (e.g., ACME email / ToS agreement).
func WithInteractive() ObtainOption {
	return func(o *obtainOptions) { o.interactive = true }
}

// WithObtainSpecID restricts [Manager.Obtain] to a specific CertSpec slot ID.
func WithObtainSpecID(specID string) ObtainOption {
	return func(o *obtainOptions) {
		o.specID = specID
		o.hasSpecID = true
	}
}

// RenewOption configures a call to [Manager.Renew].
type RenewOption func(*renewOptions)

type renewOptions struct {
	force       bool
	rotateKey   bool
	async       bool
	interactive bool
	liveCache   bool
	specID      string
	hasSpecID   bool
}

// WithForce forces renewal even if the certificate is not yet due.
func WithForce() RenewOption {
	return func(o *renewOptions) { o.force = true }
}

// WithRotateKey forces generating a fresh private key even when ReusePrivateKeys is enabled.
func WithRotateKey() RenewOption {
	return func(o *renewOptions) { o.rotateKey = true }
}

// WithRenewAsync runs renewal with retry backoff and non-interactive mode.
func WithRenewAsync() RenewOption {
	return func(o *renewOptions) { o.async = true }
}

// WithRenewInteractive allows stdin prompts during foreground renewal.
func WithRenewInteractive() RenewOption {
	return func(o *renewOptions) { o.interactive = true }
}

// WithLiveCache forces a single non-interactive renewal of an already-cached
// managed certificate and atomically swaps it into the in-memory cache before
// returning (replacing v0.x RenewManagedCertificate).
func WithLiveCache() RenewOption {
	return func(o *renewOptions) {
		o.liveCache = true
		o.force = true
	}
}

// WithSpecID targets a specific CertSpec slot ID ("" for the primary cert).
func WithSpecID(specID string) RenewOption {
	return func(o *renewOptions) {
		o.specID = specID
		o.hasSpecID = true
	}
}

// UnmanagedOptions configures adding unmanaged certificates to a [Manager].
type UnmanagedOptions struct {
	// Tags are arbitrary user-defined labels attached to the certificate.
	Tags []string

	// SANs optionally overrides the lookup names derived from the leaf cert.
	SANs []string

	// Replace removes any other cached certificates matching the same SANs
	// before inserting this certificate.
	Replace bool

	// Scope associates this certificate with a named reload scope for use with
	// [Manager.SyncUnmanaged].
	Scope string
}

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
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

// ACMEAccountConfig groups ACME account credentials and registration settings.
type ACMEAccountConfig struct {
	// Email is the contact address for creating or selecting an ACME account.
	Email string

	// Key signs ACME requests using an externally managed crypto.Signer
	// (RSA, ECDSA P-256/P-384/P-521, or ML-DSA-44/65/87). Mutually exclusive
	// with KeyPEM.
	Key crypto.Signer `json:"-"`

	// KeyPEM is the PEM-encoded private key of an existing ACME account.
	// Mutually exclusive with Key.
	KeyPEM string

	// KeySource generates private keys for newly created managed ACME accounts
	// (and for RolloverAccountKey when no explicit key is supplied).
	// Defaults to ECDSA P-384.
	KeySource KeyGenerator `json:"-"`

	// Agreed signifies agreement to the CA's terms of service.
	Agreed bool

	// ExternalAccount binds the ACME account via EAB (RFC 8555 §7.3.4).
	ExternalAccount *acme.EAB

	// OnNew is called before a new ACME account is registered with the CA.
	OnNew func(context.Context, *ACMEIssuer, acme.Account) (acme.Account, error)
}

// ACMEChallengeConfig groups ACME domain validation challenge settings.
type ACMEChallengeConfig struct {
	// Solvers maps ACME challenge types (e.g., acme.ChallengeTypeDNS01,
	// acme.ChallengeTypeDNSPersist01, acme.ChallengeTypeDNSAccount01, or
	// custom solvers) to custom acmez.Solver implementations.
	// When non-empty, only these solvers are enabled (HTTP-01 and TLS-ALPN-01
	// are not added automatically unless explicitly included in Solvers).
	Solvers map[string]acmez.Solver

	// DisableHTTP disables the built-in http-01 challenge solver.
	DisableHTTP bool

	// DisableTLSALPN disables the built-in tls-alpn-01 challenge solver.
	DisableTLSALPN bool

	// DisableDistributed disables writing challenge tokens to shared Storage
	// (only in-process ChallengeRegistry is used; blind HTTP-01 fallback is
	// still attempted for unrecognized tokens).
	DisableDistributed bool

	// TLSALPNKeySource optionally generates keys for self-signed tls-alpn-01
	// challenge certificates (e.g., ML-DSA under GODEBUG=tlsauth=pq).
	// If nil, acmez generates a fresh ECDSA P-384 key per challenge.
	TLSALPNKeySource KeyGenerator `json:"-"`

	// ListenHost is the bind host (without port) for standalone challenge listeners.
	ListenHost string

	// HTTPPort overrides the port for the standalone HTTP-01 listener (default 80).
	HTTPPort int

	// TLSALPNPort overrides the port for the standalone TLS-ALPN-01 listener (default 443).
	TLSALPNPort int
}

// ValidityWindow optionally requests certificate NotBefore/NotAfter offsets
// from issuance time (RFC 8555 §7.4).
type ValidityWindow struct {
	NotBefore time.Duration
	NotAfter  time.Duration
}

// RateLimitConfig configures the internal ACME order throttle for an issuer.
type RateLimitConfig struct {
	Events int
	Window time.Duration
}

// ChainPreference describes the client's preferred certificate chain when an
// ACME CA offers alternate chains.
type ChainPreference struct {
	// Smallest prefers chains with fewest bytes when true, or largest when false.
	Smallest *bool

	// Prefer selects the first chain for which it returns true (after Smallest
	// sorting). Evaluated before AnyCommonName and RootCommonName.
	Prefer func(chain []*x509.Certificate) bool `json:"-"`

	// AnyCommonName selects the first chain having any issuer with a matching CN.
	AnyCommonName []string

	// RootCommonName selects the first chain whose root has a matching CN.
	RootCommonName []string
}

// ACMEIssuer obtains and manages certificates via the ACME protocol (RFC 8555,
// RFC 9773 ARI, RFC 9964 ML-DSA accounts, ACME Profiles, MTC OptionalAlternates).
//
// Its zero value is valid and ready to use with sensible defaults (Let's
// Encrypt production CA, staging TestCA, ECDSA P-384 account keys, default
// HTTP client). No constructor or back-pointer to Manager is required.
type ACMEIssuer struct {
	// CA is the ACME directory URL. Empty defaults to LetsEncryptProductionCA.
	CA string

	// TestCA is an optional staging/testing ACME directory used on retry
	// attempts. When CA is empty (or LetsEncryptProductionCA) and TestCA is
	// empty, defaults to LetsEncryptStagingCA.
	TestCA string

	// Profile selects an ACME profile offered by the CA (e.g., "shortlived" or
	// "mtcshortlived"). When non-empty, it is incorporated into IssuerKey().
	Profile string

	// MTCProfile optionally specifies the CA's Merkle Tree Certificate profile
	// name for automatic dual-cert management under Policy{PQC: PQCPreferred}.
	// If empty, CertMagic auto-discovers an MTC profile (such as "mtcshortlived")
	// from the CA's ACME directory metadata.
	MTCProfile string

	Account    ACMEAccountConfig
	Challenges ACMEChallengeConfig
	Chains     ChainPreference
	Validity   ValidityWindow

	// HTTPClient optionally overrides the HTTP client used for ACME requests.
	// If nil, a lazily-initialized default client is created using TrustedRoots,
	// Resolver, and HTTPProxy.
	HTTPClient   *http.Client
	TrustedRoots *x509.CertPool
	Resolver     string
	HTTPProxy    func(*http.Request) (*url.URL, error)

	// PollTimeout caps how long to poll pending ACME orders/authorizations.
	PollTimeout time.Duration

	// RateLimit overrides the default internal order throttle (10 events / 10s).
	RateLimit *RateLimitConfig

	// UserAgent optionally prepends an application identifier to "CertMagic".
	UserAgent string

	// Logger optionally overrides the Manager's logger for this issuer.
	Logger *slog.Logger

	// Synchronized internal runtime state.
	mu               sync.Mutex
	email            string
	agreed           bool
	httpOnce         sync.Once
	cachedHTTPClient *http.Client
	dirMu            sync.Mutex
	cachedDir        *acme.Directory
}

func (am *ACMEIssuer) effectiveCA() string {
	if am.CA == "" {
		return LetsEncryptProductionCA
	}
	return am.CA
}

func (am *ACMEIssuer) effectiveTestCA() string {
	if am.TestCA != "" {
		return am.TestCA
	}
	if am.CA == "" || am.CA == LetsEncryptProductionCA {
		return LetsEncryptStagingCA
	}
	return ""
}

func (am *ACMEIssuer) loggerFor(env IssuerEnv) *slog.Logger {
	if am.Logger != nil {
		return am.Logger
	}
	return env.LoggerOrDefault()
}

// IssuerKey returns the unique issuer key for storage. When Profile is empty,
// the format matches v0.x (e.g., "acme-v02.api.letsencrypt.org-directory").
// When Profile is non-empty, "__<safeProfile>" is appended so different
// profiles (such as MTC vs. classic) coexist cleanly in storage.
func (am *ACMEIssuer) IssuerKey() string {
	base := am.issuerKeyForURL(am.effectiveCA())
	if am.Profile != "" {
		return base + "__" + StorageKeys.Safe(am.Profile)
	}
	return base
}

func (am *ACMEIssuer) issuerKeyForURL(ca string) string {
	key := ca
	if caURL, err := url.Parse(key); err == nil {
		key = caURL.Host
		if caURL.Path != "" {
			const hyphen = "-"
			repl := strings.NewReplacer("/", hyphen, "\\", hyphen)
			p := strings.Trim(repl.Replace(caURL.Path), hyphen)
			if p != "" {
				key += hyphen + p
			}
		}
	}
	return key
}

func (am *ACMEIssuer) getEmail() string {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.email != "" {
		return am.email
	}
	return strings.TrimSpace(strings.ToLower(am.Account.Email))
}

func (am *ACMEIssuer) isAgreed() bool {
	am.mu.Lock()
	defer am.mu.Unlock()
	return am.agreed || am.Account.Agreed
}

// TLSALPNKeySource implements [TLSALPNKeySourceProvider].
func (am *ACMEIssuer) TLSALPNKeySource() KeyGenerator {
	return am.Challenges.TLSALPNKeySource
}

// MTCCompanion implements [MTCCompanionProvider], synthesizing an opportunistic
// MTC companion issuer sharing am's CA, account, solvers, and HTTP client when
// Policy.PQC is PQCPreferred.
func (am *ACMEIssuer) MTCCompanion(ctx context.Context, env IssuerEnv) (Issuer, KeyType, bool) {
	profile := am.MTCProfile
	if profile == "" {
		// If the user explicitly configured a non-empty Profile without setting
		// MTCProfile, don't second-guess their explicit profile selection.
		if am.Profile != "" {
			return nil, "", false
		}
		dir, err := am.cachedDirectory(ctx, env)
		if err != nil || dir.Meta == nil || len(dir.Meta.Profiles) == 0 {
			return nil, "", false
		}
		if _, ok := dir.Meta.Profiles["mtcshortlived"]; ok {
			profile = "mtcshortlived"
		} else {
			// Deterministic scan for any profile name beginning with "mtc".
			var names []string
			for name := range dir.Meta.Profiles {
				if strings.HasPrefix(strings.ToLower(name), "mtc") {
					names = append(names, name)
				}
			}
			if len(names) == 0 {
				return nil, "", false
			}
			sort.Strings(names)
			profile = names[0]
		}
	}

	companion := &ACMEIssuer{
		CA:           am.effectiveCA(),
		TestCA:       am.effectiveTestCA(),
		Profile:      profile,
		Account:      am.Account,
		Challenges:   am.Challenges,
		Chains:       am.Chains,
		Validity:     am.Validity,
		HTTPClient:   am.getHTTPClient(),
		TrustedRoots: am.TrustedRoots,
		Resolver:     am.Resolver,
		HTTPProxy:    am.HTTPProxy,
		PollTimeout:  am.PollTimeout,
		RateLimit:    am.RateLimit,
		UserAgent:    am.UserAgent,
		Logger:       am.Logger,
	}
	return companion, MLDSA44, true
}

func (am *ACMEIssuer) cachedDirectory(ctx context.Context, env IssuerEnv) (acme.Directory, error) {
	am.dirMu.Lock()
	if am.cachedDir != nil {
		dir := *am.cachedDir
		am.dirMu.Unlock()
		return dir, nil
	}
	am.dirMu.Unlock()

	dir, err := am.GetDirectory(ctx, env)
	if err != nil {
		return acme.Directory{}, err
	}
	am.dirMu.Lock()
	am.cachedDir = &dir
	am.dirMu.Unlock()
	return dir, nil
}

// PreCheck implements [PreChecker].
func (am *ACMEIssuer) PreCheck(ctx context.Context, env IssuerEnv, names []string, interactive bool) error {
	if am.Account.Key != nil && am.Account.KeyPEM != "" {
		return fmt.Errorf("Account.Key and Account.KeyPEM are mutually exclusive")
	}
	ca := am.effectiveCA()
	publicCAsAndIPCerts := map[string]bool{
		"api.letsencrypt.org": true,
		"acme.zerossl.com":    false,
		"api.pki.goog":        true,
		"api.buypass.com":     false,
		"acme.ssl.com":        false,
	}
	var publicCA, ipCertAllowed bool
	for caSubstr, ipCert := range publicCAsAndIPCerts {
		if strings.Contains(ca, caSubstr) {
			publicCA, ipCertAllowed = true, ipCert
			break
		}
	}
	if publicCA {
		for _, name := range names {
			if !SubjectQualifiesForPublicCert(name) {
				return fmt.Errorf("subject %q does not qualify for a public certificate", name)
			}
			if !ipCertAllowed && SubjectIsIP(name) {
				return fmt.Errorf("subject %q cannot have public IP certificate from %s", name, ca)
			}
		}
	}
	return am.setEmail(ctx, env, interactive)
}

// Issue implements [Issuer].
func (am *ACMEIssuer) Issue(ctx context.Context, req IssueRequest) (*IssuedCertificate, error) {
	if req.CSR == nil {
		if req.PrivateKey == nil || len(req.Identifiers) == 0 {
			return nil, fmt.Errorf("IssueRequest requires CSR or Identifiers+PrivateKey")
		}
		var err error
		req.CSR, err = GenerateCSR(req.PrivateKey, req.Identifiers)
		if err != nil {
			return nil, err
		}
	}

	isRetry := req.Attempt > 0
	cert, usedTestCA, err := am.doIssue(ctx, req)
	if err != nil {
		return nil, err
	}

	if isRetry && usedTestCA && am.effectiveCA() != am.effectiveTestCA() {
		prodReq := req
		prodReq.Attempt = 0
		cert, _, err = am.doIssue(ctx, prodReq)
		if err != nil {
			var problem acme.Problem
			if errors.As(err, &problem) && problem.Status == http.StatusTooManyRequests {
				return nil, err
			}
			return nil, ErrNoRetry{err}
		}
	}

	return cert, nil
}

func (am *ACMEIssuer) doIssue(ctx context.Context, req IssueRequest) (*IssuedCertificate, bool, error) {
	logger := am.loggerFor(req.Env)
	useTestCA := req.Attempt > 0
	client, err := am.newACMEClientWithAccount(ctx, req.Env, useTestCA, req.Interactive)
	if err != nil {
		return nil, false, err
	}
	usingTestCA := client.usingTestCA()

	nameSet := namesFromCSR(req.CSR)
	if !useTestCA {
		if err := client.throttle(ctx, req.Env, nameSet); err != nil {
			return nil, usingTestCA, err
		}
	}

	params, err := acmez.OrderParametersFromCSR(client.account, req.CSR)
	if err != nil {
		return nil, false, fmt.Errorf("generating order parameters from CSR: %w", err)
	}
	if am.Validity.NotBefore != 0 {
		params.NotBefore = time.Now().Add(am.Validity.NotBefore)
	}
	if am.Validity.NotAfter != 0 {
		params.NotAfter = time.Now().Add(am.Validity.NotAfter)
	}
	params.Profile = am.Profile

	// Send ARI Replaces only when targeting the same CA (and account, when recorded),
	// not on test CA, and skip once on attempt 2 in case of stale certID state.
	if !req.Env.DisableARI && !usingTestCA && req.Attempt != 2 && req.Replaces != nil {
		sameCA := req.ReplacesCA == "" || req.ReplacesCA == am.effectiveCA()
		sameAcct := req.ReplacesAccount == "" || client.account.Location == "" || req.ReplacesAccount == client.account.Location
		if sameCA && sameAcct {
			params.Replaces = req.Replaces
		}
	}

	var certChains []acme.Certificate
	for range 2 {
		logger.Info("using ACME account",
			slog.String("account_id", params.Account.Location),
			slog.Any("account_contact", params.Account.Contact))

		certChains, err = client.acmeClient.ObtainCertificate(withACMEAccount(ctx, client.account), params)
		if err != nil {
			var prob acme.Problem
			if errors.As(err, &prob) && prob.Type == acme.ProblemTypeAccountDoesNotExist {
				logger.Warn("ACME account does not exist on server; attempting to recreate",
					slog.String("account_id", client.account.Location),
					slog.String("directory", client.acmeClient.Directory),
					slog.Any("problem", prob))

				if delErr := am.deleteAccountLocally(ctx, req.Env, client.acmeClient.Directory, client.account); delErr != nil {
					return nil, usingTestCA, fmt.Errorf("%v ACME account no longer exists on CA, and resetting local copy failed: %w", nameSet, delErr)
				}
				client, err = am.newACMEClientWithAccount(ctx, req.Env, useTestCA, req.Interactive)
				if err != nil {
					return nil, false, err
				}
				params.Account = client.account
				continue
			}
			return nil, usingTestCA, fmt.Errorf("%v %w (ca=%s)", nameSet, err, client.acmeClient.Directory)
		}
		break
	}
	if len(certChains) == 0 {
		return nil, usingTestCA, fmt.Errorf("no certificate chains returned by CA")
	}

	preferred := am.selectPreferredChain(certChains, logger)

	// Preserve any distinct alternate chains returned alongside the primary
	// chain if they carry distinct Trust Anchor IDs (e.g., MTC alternates).
	var alternates []CertificateChain
	for _, c := range certChains {
		if c.URL == preferred.URL && string(c.ChainPEM) == string(preferred.ChainPEM) {
			continue
		}
		if len(c.TrustAnchorID) > 0 || len(c.TrustAnchorGroups) > 0 {
			alternates = append(alternates, CertificateChain{
				ChainPEM:          c.ChainPEM,
				URL:               c.URL,
				TrustAnchorID:     slices.Clone(c.TrustAnchorID),
				TrustAnchorGroups: cloneByteSlices(c.TrustAnchorGroups),
			})
		}
	}

	ic := &IssuedCertificate{
		Chain: CertificateChain{
			ChainPEM:          preferred.ChainPEM,
			URL:               preferred.URL,
			TrustAnchorID:     slices.Clone(preferred.TrustAnchorID),
			TrustAnchorGroups: cloneByteSlices(preferred.TrustAnchorGroups),
		},
		Alternates:         alternates,
		OptionalAlternates: slices.Clone(preferred.OptionalAlternates),
		Metadata:           preferred,
	}

	logger.Debug("selected certificate chain",
		slog.String("url", preferred.URL),
		slog.Int("optional_alternates", len(preferred.OptionalAlternates)))

	return ic, usingTestCA, nil
}

func (am *ACMEIssuer) selectPreferredChain(certChains []acme.Certificate, logger *slog.Logger) acme.Certificate {
	hasFilter := am.Chains.Prefer != nil ||
		len(am.Chains.AnyCommonName) > 0 ||
		len(am.Chains.RootCommonName) > 0

	if len(certChains) == 1 {
		if hasFilter {
			logger.Debug("only one chain offered; selecting it regardless of preferences",
				slog.String("chain_url", certChains[0].URL))
		}
		return certChains[0]
	}

	chains := slices.Clone(certChains)
	if am.Chains.Smallest != nil {
		if *am.Chains.Smallest {
			sort.Slice(chains, func(i, j int) bool {
				return len(chains[i].ChainPEM) < len(chains[j].ChainPEM)
			})
		} else {
			sort.Slice(chains, func(i, j int) bool {
				return len(chains[i].ChainPEM) > len(chains[j].ChainPEM)
			})
		}
	}

	if hasFilter {
		decodedChains := make([][]*x509.Certificate, len(chains))
		for i, chain := range chains {
			certs, err := parseCertsFromPEMBundle(chain.ChainPEM)
			if err != nil {
				logger.Error("unable to parse PEM certificate chain", slog.Int("chain", i), slog.Any("error", err))
				continue
			}
			decodedChains[i] = certs
		}

		if am.Chains.Prefer != nil {
			for i, chain := range decodedChains {
				if len(chain) == 0 {
					continue
				}
				if am.Chains.Prefer(chain) {
					logger.Debug("found preferred certificate chain by custom predicate", slog.Int("chain", i))
					return chains[i]
				}
			}
		}

		if len(am.Chains.AnyCommonName) > 0 {
			for _, prefAnyCN := range am.Chains.AnyCommonName {
				for i, chain := range decodedChains {
					for _, cert := range chain {
						if cert.Issuer.CommonName == prefAnyCN {
							logger.Debug("found preferred certificate chain by issuer CN",
								slog.String("preference", prefAnyCN),
								slog.Int("chain", i))
							return chains[i]
						}
					}
				}
			}
		}

		if len(am.Chains.RootCommonName) > 0 {
			for _, prefRootCN := range am.Chains.RootCommonName {
				for i, chain := range decodedChains {
					if len(chain) == 0 {
						continue
					}
					if chain[len(chain)-1].Issuer.CommonName == prefRootCN {
						logger.Debug("found preferred certificate chain by root CN",
							slog.String("preference", prefRootCN),
							slog.Int("chain", i))
						return chains[i]
					}
				}
			}
		}

		logger.Warn("did not find chain matching preferences; using first")
	}

	return chains[0]
}

// Revoke implements [Revoker].
func (am *ACMEIssuer) Revoke(ctx context.Context, env IssuerEnv, cert CertificateResource, reason int) error {
	client, err := am.newACMEClientWithAccount(ctx, env, false, false)
	if err != nil {
		return err
	}
	certs, err := parseCertsFromPEMBundle(cert.CertificatePEM)
	if err != nil {
		return err
	}
	return client.revoke(ctx, certs[0], reason)
}

// GetRenewalInfo implements [RenewalInfoGetter].
func (am *ACMEIssuer) GetRenewalInfo(ctx context.Context, env IssuerEnv, cert Certificate) (acme.RenewalInfo, error) {
	acmeClient, err := am.newBasicACMEClient(env)
	if err != nil {
		return acme.RenewalInfo{}, err
	}
	return acmeClient.GetRenewalInfo(ctx, cert.Certificate.Leaf)
}

// FetchAlternateChain implements [AlternateChainFetcher], downloading a
// deferred optional alternate chain (such as a landmark-relative MTC) via
// acmez's GetCertificateChain. Returns *acme.CertificatePendingError verbatim
// on HTTP 202 so the caller can honor Retry-After.
func (am *ACMEIssuer) FetchAlternateChain(ctx context.Context, env IssuerEnv, _ Certificate, altURL string) ([]CertificateChain, error) {
	client, err := am.newACMEClientWithAccount(ctx, env, false, false)
	if err != nil {
		return nil, err
	}
	certs, err := client.acmeClient.GetCertificateChain(ctx, client.account, altURL)
	if err != nil {
		return nil, err
	}
	out := make([]CertificateChain, 0, len(certs))
	for _, c := range certs {
		out = append(out, CertificateChain{
			ChainPEM:          c.ChainPEM,
			URL:               c.URL,
			TrustAnchorID:     slices.Clone(c.TrustAnchorID),
			TrustAnchorGroups: cloneByteSlices(c.TrustAnchorGroups),
			Signatureless:     true,
		})
	}
	return out, nil
}

// HandleHTTPChallenge implements [HTTPChallengeHandler], solving ACME HTTP-01
// requests via ChallengeRegistry, distributed Storage, or blind thumbprint
// fallback when DisableDistributed is set.
func (am *ACMEIssuer) HandleHTTPChallenge(w http.ResponseWriter, r *http.Request, env IssuerEnv) bool {
	if am == nil || am.Challenges.DisableHTTP || !LooksLikeHTTPChallenge(r) {
		return false
	}
	logger := am.loggerFor(env)
	host := hostOnly(r.Host)

	// 1. Check in-process ChallengeRegistry.
	if env.Challenges != nil {
		if chal, ok := env.Challenges.Get(host); ok {
			if solveHTTPChallenge(logger, w, r, chal.Challenge, false) {
				return true
			}
		}
	}

	// 2. Check distributed storage unless disabled.
	if !am.Challenges.DisableDistributed && env.Storage != nil {
		prefix := storageKeyACMECAPrefix(am.IssuerKey())
		chal, err := LoadChallengeToken(r.Context(), env.Storage, prefix, host)
		if err == nil {
			return solveHTTPChallenge(logger, w, r, chal, true)
		}
		logFn := logger.Warn
		switch {
		case errors.Is(err, fs.ErrNotExist), errors.Is(err, errNoACMEChallengeInfo):
			logFn = logger.Debug
		case errors.Is(err, context.Canceled) && errors.Is(r.Context().Err(), context.Canceled):
			logFn = logger.Debug
		}
		logFn("looking up info for HTTP challenge",
			slog.String("uri", r.RequestURI),
			slog.String("identifier", host),
			slog.String("remote", r.RemoteAddr),
			slog.String("user_agent", r.Header.Get("User-Agent")),
			slog.Any("error", err))
		return false
	}

	// 3. Blind HTTP-01 fallback when distributed solvers are disabled.
	if am.Challenges.DisableDistributed &&
		strings.HasPrefix(r.URL.Path, acmeHTTPChallengeBasePath) &&
		strings.Count(r.URL.Path, "/") == 3 &&
		r.Method == http.MethodGet {
		token := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		if allBase64URL(token) {
			if err := am.solveHTTPChallengeBlindly(w, r, env, token); err != nil {
				logger.Error("solving http-01 challenge blindly",
					slog.String("identifier", host),
					slog.Any("error", err))
			}
			return true
		}
	}

	return false
}

func (am *ACMEIssuer) solveHTTPChallengeBlindly(w http.ResponseWriter, r *http.Request, env IssuerEnv, token string) error {
	acct, err := am.getAccountToUse(r.Context(), env, am.effectiveCA())
	if err != nil {
		return fmt.Errorf("getting account for blind HTTP-01: %w", err)
	}
	thumbprint, err := acct.Thumbprint()
	if err != nil {
		return fmt.Errorf("encoding account thumbprint: %w", err)
	}
	w.Header().Add("Content-Type", "text/plain")
	_, _ = w.Write([]byte(token + "." + thumbprint))
	r.Close = true
	am.loggerFor(env).Info("served key authentication",
		slog.String("identifier", hostOnly(r.Host)),
		slog.String("challenge_type", "http-01"),
		slog.String("remote", r.RemoteAddr),
		slog.Bool("distributed", false),
		slog.Bool("blind", true),
		slog.String("ca", am.effectiveCA()))
	return nil
}

// Well-known ACME CA directory endpoints.
const (
	LetsEncryptStagingCA    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	LetsEncryptProductionCA = "https://acme-v02.api.letsencrypt.org/directory"
	ZeroSSLProductionCA     = "https://acme.zerossl.com/v2/DV90"
	GoogleTrustStagingCA    = "https://dv.acme-v02.test-api.pki.goog/directory"
	GoogleTrustProductionCA = "https://dv.acme-v02.api.pki.goog/directory"
)

const prefixACME = "acme"

var (
	_ Issuer                   = (*ACMEIssuer)(nil)
	_ PreChecker               = (*ACMEIssuer)(nil)
	_ Revoker                  = (*ACMEIssuer)(nil)
	_ RenewalInfoGetter        = (*ACMEIssuer)(nil)
	_ AlternateChainFetcher    = (*ACMEIssuer)(nil)
	_ HTTPChallengeHandler     = (*ACMEIssuer)(nil)
	_ TLSALPNKeySourceProvider = (*ACMEIssuer)(nil)
	_ MTCCompanionProvider     = (*ACMEIssuer)(nil)
)

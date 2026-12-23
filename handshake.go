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
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/net/idna"
)

var (
	// ErrCertDenied indicates an explicit denial by the on-demand allowlist
	// or a DecisionFunc that returns or wraps this error.
	ErrCertDenied = errors.New("certificate denied")

	// ErrInvalidSubject indicates that a handshake name failed IDNA conversion
	// or did not pass SubjectQualifiesForCert.
	ErrInvalidSubject = errors.New("subject name does not qualify for certificate")

	// ErrCertNotAvailable indicates that no matching certificate is available.
	ErrCertNotAvailable = errors.New("no certificate available")

	// ErrCertTimeout indicates that a handshake timed out waiting for another
	// goroutine to load, obtain, or renew a certificate.
	ErrCertTimeout = errors.New("timed out waiting")
)

// GetCertificate selects or obtains a certificate to satisfy clientHello.
// Safe for direct assignment to tls.Config.GetCertificate.
func (m *Manager) GetCertificate(clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.GetCertificateWithContext(clientHello.Context(), clientHello)
}

// GetCertificateWithContext is like [Manager.GetCertificate] with an explicit context.
func (m *Manager) GetCertificateWithContext(ctx context.Context, clientHello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithValue(ctx, ClientHelloInfoCtxKey, clientHello)

	// Special case: ACME TLS-ALPN-01 challenge (RFC 8737).
	if clientHello.ServerName != "" &&
		len(clientHello.SupportedProtos) == 1 &&
		clientHello.SupportedProtos[0] == acmez.ACMETLS1Protocol {
		challengeCert, distributed, err := m.getTLSALPNChallengeCert(ctx, clientHello)
		if err != nil {
			m.loggerOrDefault().Error("tls-alpn challenge",
				slog.String("remote", remoteAddrString(clientHello)),
				slog.String("server_name", clientHello.ServerName),
				slog.Any("error", err))
			return nil, err
		}
		m.loggerOrDefault().Info("served key authentication certificate",
			slog.String("server_name", clientHello.ServerName),
			slog.String("challenge_type", "tls-alpn-01"),
			slog.String("remote", remoteAddrString(clientHello)),
			slog.Bool("distributed", distributed))
		return challengeCert, nil
	}

	p, err := m.policyFor(ctx, normalizedName(clientHello.ServerName))
	if err != nil {
		return nil, err
	}

	if m.shouldEmit(p, EventTLSGetCertificate) {
		ch := clientHelloWithoutConn(clientHello)
		if err := m.emit(ctx, p, Event{
			Kind:        EventTLSGetCertificate,
			Identifier:  clientHello.ServerName,
			ClientHello: &ch,
		}); err != nil {
			m.loggerOrDefault().Error("TLS handshake aborted by event handler",
				slog.String("server_name", clientHello.ServerName),
				slog.String("remote", remoteAddrString(clientHello)),
				slog.Any("error", err))
			return nil, fmt.Errorf("handshake aborted by event handler: %w", err)
		}
	}

	cert, err := m.getCertDuringHandshake(ctx, p, clientHello, true)
	if err != nil {
		return nil, err
	}
	return &cert.Certificate, nil
}

func (m *Manager) getCertificateFromCache(p *Policy, hello *tls.ClientHelloInfo) (cert Certificate, matched, defaulted bool) {
	name := normalizedName(hello.ServerName)

	if name == "" {
		if hello.Conn != nil {
			addr := localIPFromConn(hello.Conn)
			cert, matched = m.selectCert(p, hello, addr)
			if matched {
				return
			}
		}
		if p.DefaultServerName != "" {
			cert, defaulted = m.selectCert(p, hello, normalizedName(p.DefaultServerName))
			if defaulted {
				return
			}
		}
	} else {
		cert, matched = m.selectCert(p, hello, name)
		if matched {
			return
		}
		labels := strings.Split(name, ".")
		for i := range labels {
			labels[i] = "*"
			candidate := strings.Join(labels, ".")
			cert, matched = m.selectCert(p, hello, candidate)
			if matched {
				if p.OnDemand != nil && cert.managed && cert.Expired() {
					return Certificate{}, false, false
				}
				return
			}
		}
	}

	if p.FallbackServerName != "" {
		cert, defaulted = m.selectCert(p, hello, normalizedName(p.FallbackServerName))
		if defaulted {
			return
		}
	}
	return
}

func (m *Manager) selectCert(p *Policy, hello *tls.ClientHelloInfo, name string) (Certificate, bool) {
	logger := m.loggerOrDefault().With(slog.String("component", "handshake"))
	choices := m.getAllMatchingCerts(name)

	if len(choices) == 0 {
		if p.CertSelection == nil {
			logger.Debug("no matching certificates and no custom selection logic", slog.String("identifier", name))
			return Certificate{}, false
		}
		logger.Debug("no matching certificate; will choose from all certificates", slog.String("identifier", name))
		choices = m.getAllCerts()
	}

	if p.CertSelection == nil {
		cert, err := DefaultCertificateSelector(hello, choices)
		logger.Debug("default certificate selection results",
			slog.Any("error", err),
			slog.String("identifier", name),
			slog.Any("subjects", cert.Names),
			slog.Bool("managed", cert.managed),
			slog.String("issuer_key", cert.issuerKey),
			slog.String("spec_id", cert.specID),
			slog.String("hash", cert.hash))
		return cert, err == nil
	}

	cert, err := p.CertSelection.SelectCertificate(hello, choices)
	logger.Debug("custom certificate selection results",
		slog.Any("error", err),
		slog.String("identifier", name),
		slog.Any("subjects", cert.Names),
		slog.Bool("managed", cert.managed),
		slog.String("issuer_key", cert.issuerKey),
		slog.String("spec_id", cert.specID),
		slog.String("hash", cert.hash))
	return cert, err == nil
}

// clientSupportsTrustAnchor reports whether hello advertised a TLS Trust Anchor
// ID matching tai or taiGroups (draft-ietf-tls-trust-anchor-ids).
//
// Go 1.27 crypto/tls does not yet expose ClientHelloInfo trust anchors, so this
// returns false by default, guaranteeing MTC certificates are never blindly
// served to clients that lack TAI support. Overridable for tests and ready to
// wire directly once Go's crypto/tls adds TAI negotiation.
var clientSupportsTrustAnchor = func(hello *tls.ClientHelloInfo, trustAnchorID []byte, trustAnchorGroups [][]byte) bool {
	return false
}

// DefaultCertificateSelector chooses the best certificate for hello from choices.
//
// Ranking among client-supported, unexpired candidates:
//  1. TAI-matched signatureless / landmark-relative MTC
//  2. TAI-matched standalone MTC
//  3. Pure ML-DSA X.509 (ML-DSA-87 > ML-DSA-65 > ML-DSA-44)
//  4. Strong classical (ECDSA P-521 > P-384 > RSA >= 3072)
//  5. Other classical (Ed25519 > P-256 > RSA-2048)
//
// An MTC certificate or alternate is eligible ONLY when the client advertises a
// matching Trust Anchor ID (protecting clients that support ML-DSA without TAI).
func DefaultCertificateSelector(hello *tls.ClientHelloInfo, choices []Certificate) (Certificate, error) {
	if len(choices) == 0 {
		return Certificate{}, ErrCertNotAvailable
	}

	// Fast path: single classical certificate with no alternates.
	if len(choices) == 1 && len(choices[0].alternates) == 0 && !choices[0].IsMTC() {
		return choices[0], nil
	}

	now := time.Now()
	var best Certificate
	hasBest := false
	bestScore := -1

	consider := func(cert Certificate, tlsCert tls.Certificate, isMTC, signatureless bool, tai []byte, taiGroups [][]byte) {
		if isMTC && !clientSupportsTrustAnchor(hello, tai, taiGroups) {
			return
		}
		if hello != nil && hello.SupportsCertificate(&tlsCert) != nil {
			return
		}
		leaf := tlsCert.Leaf
		if leaf == nil {
			leaf = cert.Leaf
		}
		unexpired := leaf != nil && now.After(leaf.NotBefore) && now.Before(expiresAt(leaf))

		score := 0
		if unexpired {
			score += 1000
		}
		switch {
		case isMTC && signatureless:
			score += 500
		case isMTC:
			score += 400
		case leaf != nil:
			score += keyStrengthScore(leaf.PublicKey)
		default:
			score += 100
		}

		if !hasBest || score > bestScore {
			chosen := cert
			chosen.Certificate = tlsCert
			if leaf != nil {
				chosen.Leaf = leaf
			}
			chosen.isMTC = isMTC
			chosen.signatureless = signatureless
			chosen.trustAnchorID = tai
			chosen.trustAnchorGroups = taiGroups
			best = chosen
			bestScore = score
			hasBest = true
		}
	}

	for _, choice := range choices {
		consider(choice, choice.Certificate, choice.IsMTC(), choice.signatureless, choice.trustAnchorID, choice.trustAnchorGroups)
		for _, alt := range choice.alternates {
			altMTC := choice.IsMTC() || len(alt.chain.TrustAnchorID) > 0 || len(alt.chain.TrustAnchorGroups) > 0 || alt.chain.Signatureless
			consider(choice, alt.tlsCert, altMTC, alt.chain.Signatureless, alt.chain.TrustAnchorID, alt.chain.TrustAnchorGroups)
		}
	}

	if hasBest {
		return best, nil
	}

	// Fallback if all choices are expired or incompatible: prefer any non-MTC
	// certificate before falling back to choices[0].
	for _, choice := range choices {
		if !choice.IsMTC() {
			return choice, nil
		}
	}
	return choices[0], nil
}

func (m *Manager) getCertDuringHandshake(ctx context.Context, p *Policy, hello *tls.ClientHelloInfo, loadOrObtainIfNecessary bool) (retCert Certificate, retErr error) {
	logger := logWithRemote(m.loggerOrDefault().With(slog.String("component", "handshake")), hello)

	cert, matched, defaulted := m.getCertificateFromCache(p, hello)
	if !matched && p.OnDemand == nil {
		cert, matched, defaulted = m.waitForManagedLoad(ctx, p, hello)
	}
	if matched {
		logger.Debug("matched certificate in cache",
			slog.Any("subjects", cert.Names),
			slog.Bool("managed", cert.managed),
			slog.Time("expiration", expiresAt(cert.Leaf)),
			slog.String("hash", cert.hash))
		if cert.managed && p.OnDemand != nil && loadOrObtainIfNecessary {
			return m.optionalMaintenance(ctx, p, m.loggerOrDefault().With(slog.String("component", "on_demand")), cert, hello)
		}
		return cert, nil
	}

	name, err := getNameFromClientHello(p, hello)
	if err != nil {
		return Certificate{}, err
	}

	m.certLoadWaitersMu.Lock()
	waiter, ok := m.certLoadWaiters[name]
	if ok {
		m.certLoadWaitersMu.Unlock()
		timeout := time.NewTimer(2 * time.Minute)
		select {
		case <-timeout.C:
			return Certificate{}, fmt.Errorf("%w to load certificate for %s", ErrCertTimeout, name)
		case <-ctx.Done():
			timeout.Stop()
			return Certificate{}, ctx.Err()
		case <-waiter.done:
			timeout.Stop()
		}
		if !waiter.cert.Empty() || waiter.err != nil {
			return waiter.cert, waiter.err
		}
		return m.getCertDuringHandshake(ctx, p, hello, false)
	}

	waiter = &certLoadWaiter{done: make(chan struct{})}
	m.certLoadWaiters[name] = waiter
	m.certLoadWaitersMu.Unlock()

	defer func() {
		m.certLoadWaitersMu.Lock()
		if waiter.cert.Empty() && waiter.err == nil {
			waiter.cert, waiter.err = retCert, retErr
		}
		close(waiter.done)
		delete(m.certLoadWaiters, name)
		m.certLoadWaitersMu.Unlock()
	}()

	externalCert, err := m.getCertFromAnyProvider(ctx, p, hello, logger)
	if err != nil {
		waiter.err = err
		return Certificate{}, err
	}
	if !externalCert.Empty() {
		waiter.cert = externalCert
		return externalCert, nil
	}

	if err := m.checkIfCertShouldBeObtained(ctx, p, name, false); err != nil {
		return Certificate{}, fmt.Errorf("certificate is not allowed for server name %s: %w", name, err)
	}

	m.cacheMu.RLock()
	cacheSize := len(m.cache)
	m.cacheMu.RUnlock()

	cacheCapacity := float64(m.getCapacity())
	cacheAlmostFull := cacheCapacity > 0 && float64(cacheSize) >= cacheCapacity*.9
	loadDynamically := p.OnDemand != nil || cacheAlmostFull

	if loadDynamically && loadOrObtainIfNecessary {
		loadedCert, err := m.loadCertFromStorage(ctx, p, logger, hello)
		if err == nil {
			return loadedCert, nil
		}
		logger.Debug("did not load cert from storage",
			slog.String("server_name", hello.ServerName),
			slog.Any("error", err))
		if p.OnDemand != nil {
			return m.obtainOnDemandCertificate(ctx, p, hello)
		}
	}

	if defaulted {
		logger.Debug("fell back to default certificate",
			slog.Any("subjects", cert.Names),
			slog.Bool("managed", cert.managed),
			slog.Time("expiration", expiresAt(cert.Leaf)),
			slog.String("hash", cert.hash))
		return cert, nil
	}

	logger.Debug("no certificate matching TLS ClientHello",
		slog.String("server_name", hello.ServerName),
		slog.String("remote", remoteAddrString(hello)),
		slog.String("identifier", name),
		slog.Bool("on_demand", p.OnDemand != nil))

	return Certificate{}, fmt.Errorf("%w for '%s'", ErrCertNotAvailable, name)
}

func (m *Manager) waitForManagedLoad(ctx context.Context, p *Policy, hello *tls.ClientHelloInfo) (cert Certificate, matched, defaulted bool) {
	name, err := getNameFromClientHello(p, hello)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, managedLoadWaitTimeout)
	defer cancel()
	for {
		exact, wildcard := m.managedLoadChans(name)
		cert, matched, defaulted = m.getCertificateFromCache(p, hello)
		if matched || (exact == nil && wildcard == nil) {
			return
		}
		if defaulted && hello.ServerName == "" {
			return
		}
		select {
		case <-exact:
		case <-wildcard:
		case <-ctx.Done():
			return
		}
	}
}

func (m *Manager) loadCertFromStorage(ctx context.Context, p *Policy, logger *slog.Logger, hello *tls.ClientHelloInfo) (Certificate, error) {
	name, err := getNameFromClientHello(p, hello)
	if err != nil {
		return Certificate{}, err
	}
	specs := m.specsForPolicy(ctx, p)
	var loadedCert Certificate
	loadedAny := false
	var primaryErr error

	for _, spec := range specs {
		c, err := m.cacheManagedSpec(ctx, p, spec, name)
		if errors.Is(err, fs.ErrNotExist) {
			labels := strings.Split(name, ".")
			labels[0] = "*"
			c, err = m.cacheManagedSpec(ctx, p, spec, strings.Join(labels, "."))
			if err == nil && p.OnDemand != nil && c.Expired() {
				err = fmt.Errorf("wildcard certificate for %s has expired", name)
			}
		}
		if err != nil {
			if !spec.optional && primaryErr == nil {
				primaryErr = err
			}
			continue
		}
		loadedAny = true
		if !spec.optional || loadedCert.Empty() {
			loadedCert = c
		}
	}

	if !loadedAny {
		if primaryErr == nil {
			primaryErr = ErrCertNotAvailable
		}
		return Certificate{}, fmt.Errorf("no matching certificate to load for %s: %w", name, primaryErr)
	}

	// Re-select from cache so DefaultCertificateSelector ranks all loaded specs.
	if selected, ok, _ := m.getCertificateFromCache(p, hello); ok {
		loadedCert = selected
	}

	logger.Debug("loaded certificate from storage",
		slog.Any("subjects", loadedCert.Names),
		slog.Bool("managed", loadedCert.managed),
		slog.Time("expiration", expiresAt(loadedCert.Leaf)),
		slog.String("hash", loadedCert.hash))

	loadedCert, err = m.handshakeMaintenance(ctx, p, hello, loadedCert)
	if err != nil {
		logger.Error("maintaining newly-loaded certificate",
			slog.String("server_name", name),
			slog.Any("error", err))
	}
	return loadedCert, nil
}

func (m *Manager) optionalMaintenance(ctx context.Context, p *Policy, log *slog.Logger, cert Certificate, hello *tls.ClientHelloInfo) (Certificate, error) {
	newCert, err := m.handshakeMaintenance(ctx, p, hello, cert)
	if err == nil {
		return newCert, nil
	}
	log.Error("renewing certificate on-demand failed",
		slog.Any("subjects", cert.Names),
		slog.Time("expiration", expiresAt(cert.Leaf)),
		slog.Any("error", err))
	if cert.Expired() {
		return cert, err
	}
	return cert, nil
}

func (m *Manager) checkIfCertShouldBeObtained(ctx context.Context, p *Policy, name string, requireOnDemand bool) error {
	if requireOnDemand && (p == nil || p.OnDemand == nil) {
		return fmt.Errorf("not configured for on-demand certificate issuance")
	}
	if !SubjectQualifiesForCert(name) {
		return fmt.Errorf("%w: %s", ErrInvalidSubject, name)
	}
	if p != nil && p.OnDemand != nil {
		if p.OnDemand.DecisionFunc != nil {
			if err := p.OnDemand.DecisionFunc(ctx, name); err != nil {
				return fmt.Errorf("decision func: %w", err)
			}
			return nil
		}
		if !p.OnDemand.checkAllowlist(name) {
			return fmt.Errorf("%w: certificate for '%s' is not managed", ErrCertDenied, name)
		}
	}
	return nil
}

func (m *Manager) getCertAfterWaiting(ctx context.Context, p *Policy, logger *slog.Logger, hello *tls.ClientHelloInfo) (Certificate, error) {
	if cert, matched, _ := m.getCertificateFromCache(p, hello); matched {
		return cert, nil
	}
	return m.loadCertFromStorage(ctx, p, logger, hello)
}

func (m *Manager) obtainOnDemandCertificate(ctx context.Context, p *Policy, hello *tls.ClientHelloInfo) (Certificate, error) {
	log := logWithRemote(m.loggerOrDefault().With(slog.String("component", "on_demand")), hello)
	name, err := getNameFromClientHello(p, hello)
	if err != nil {
		return Certificate{}, err
	}

	m.obtainWaitersMu.Lock()
	wait, ok := m.obtainWaiters[name]
	if ok {
		m.obtainWaitersMu.Unlock()
		log.Debug("new certificate is already being obtained; waiting", slog.String("subject", name))
		timeout := time.NewTimer(2 * time.Minute)
		select {
		case <-timeout.C:
			return Certificate{}, fmt.Errorf("%w to obtain certificate for %s", ErrCertTimeout, name)
		case <-ctx.Done():
			timeout.Stop()
			return Certificate{}, ctx.Err()
		case <-wait:
			timeout.Stop()
		}
		return m.getCertAfterWaiting(ctx, p, log, hello)
	}

	wait = make(chan struct{})
	m.obtainWaiters[name] = wait
	m.obtainWaitersMu.Unlock()

	unblockWaiters := func() {
		m.obtainWaitersMu.Lock()
		close(wait)
		delete(m.obtainWaiters, name)
		m.obtainWaitersMu.Unlock()
	}

	log.Info("obtaining new certificate", slog.String("server_name", name))

	ctx, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()

	var cert Certificate
	specs := m.specsForPolicy(ctx, p)
	for _, spec := range specs {
		if err = m.obtainSpec(ctx, p, spec, name, true, false); err != nil {
			if spec.optional {
				log.Warn("optional on-demand certificate variant failed",
					slog.String("server_name", name),
					slog.String("spec_id", spec.id),
					slog.Any("error", err))
				err = nil
				continue
			}
			break
		}
	}
	if err == nil {
		cert, err = m.loadCertFromStorage(ctx, p, log, hello)
		if err != nil {
			log.Error("loading newly-obtained certificate from storage",
				slog.String("server_name", name),
				slog.Any("error", err))
		}
	}

	unblockWaiters()
	return cert, err
}

func (m *Manager) handshakeMaintenance(ctx context.Context, p *Policy, hello *tls.ClientHelloInfo, cert Certificate) (Certificate, error) {
	logger := m.loggerOrDefault().With(
		slog.String("component", "on_demand"),
		slog.Any("identifiers", cert.Names),
		slog.String("server_name", hello.ServerName))

	spec := m.specForCert(ctx, p, cert)

	renewIfNecessary := func(ctx context.Context, hello *tls.ClientHelloInfo, cert Certificate) (Certificate, error) {
		if cert.Leaf == nil {
			return cert, fmt.Errorf("leaf certificate is unexpectedly nil")
		}
		if m.certNeedsRenewal(p, cert.Chain(), cert.ari, true) {
			if !m.storageHasCertResourcesAnyIssuer(ctx, p, spec, cert.Names[0]) {
				logger.Debug("certificate not found on disk; obtaining new certificate")
				return m.obtainOnDemandCertificate(ctx, p, hello)
			}
			return m.renewDynamicCertificate(ctx, p, spec, hello, cert)
		}
		return cert, nil
	}

	if cert.ocsp != nil && !freshOCSP(cert.ocsp) {
		if err := stapleOCSP(ctx, p.OCSP, m.cachedStorageFor(p), &cert, nil, logger); err != nil {
			if errors.Is(err, ErrNoOCSPServerSpecified) {
				logger.Debug("stapling OCSP", slog.Any("error", err))
			} else {
				logger.Warn("stapling OCSP", slog.Any("error", err))
			}
		}
		m.cacheMu.Lock()
		if current, ok := m.cache[cert.hash]; ok {
			current.ocsp = cert.ocsp
			current.OCSPStaple = cert.OCSPStaple
			m.cache[cert.hash] = current
		}
		m.cacheMu.Unlock()
	}

	if !p.DisableARI && cert.ari.NeedsRefresh() && time.Now().Before(cert.Leaf.NotAfter) {
		go func(hello *tls.ClientHelloInfo, cert Certificate, logger *slog.Logger) {
			bgCtx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
			defer cancel()
			var err error
			cert, _, err = m.updateARI(bgCtx, p, spec, cert, logger)
			if err != nil {
				logger.Error("updating ARI", slog.Any("error", err))
			}
			if _, err = renewIfNecessary(bgCtx, hello, cert); err != nil {
				logger.Error("renewing certificate based on updated ARI", slog.Any("error", err))
			}
		}(hello, cert, logger)
	}

	if certShouldBeForceRenewed(cert) {
		logger.Warn("on-demand certificate's OCSP status is REVOKED; forcefully renewing")
		return m.renewDynamicCertificate(ctx, p, spec, hello, cert)
	}

	return renewIfNecessary(ctx, hello, cert)
}

func (m *Manager) renewDynamicCertificate(ctx context.Context, p *Policy, spec resolvedCertSpec, hello *tls.ClientHelloInfo, currentCert Certificate) (Certificate, error) {
	logger := logWithRemote(m.loggerOrDefault().With(slog.String("component", "on_demand")), hello)
	name, err := getNameFromClientHello(p, hello)
	if err != nil {
		return Certificate{}, err
	}
	timeLeft := time.Until(expiresAt(currentCert.Leaf))
	revoked := currentCert.ocsp != nil && currentCert.ocsp.Status == ocsp.Revoked

	m.obtainWaitersMu.Lock()
	wait, ok := m.obtainWaiters[name]
	if ok {
		m.obtainWaitersMu.Unlock()
		if timeLeft > 0 && !revoked {
			logger.Debug("certificate is already being renewed; serving current certificate",
				slog.Any("subjects", currentCert.Names),
				slog.Duration("remaining", timeLeft))
			return currentCert, nil
		}
		timeout := time.NewTimer(2 * time.Minute)
		select {
		case <-timeout.C:
			return Certificate{}, fmt.Errorf("%w for certificate renewal of %s", ErrCertTimeout, name)
		case <-ctx.Done():
			timeout.Stop()
			return Certificate{}, ctx.Err()
		case <-wait:
			timeout.Stop()
		}
		return m.getCertAfterWaiting(ctx, p, logger, hello)
	}

	wait = make(chan struct{})
	m.obtainWaiters[name] = wait
	m.obtainWaitersMu.Unlock()

	unblockWaiters := func() {
		m.obtainWaitersMu.Lock()
		close(wait)
		delete(m.obtainWaiters, name)
		m.obtainWaitersMu.Unlock()
	}

	renewAndReload := func(ctx context.Context, cancel context.CancelFunc) (Certificate, error) {
		defer cancel()

		if err := m.checkIfCertShouldBeObtained(ctx, p, name, true); err != nil {
			m.cacheMu.Lock()
			m.removeCertificateLocked(currentCert)
			m.cacheMu.Unlock()
			unblockWaiters()
			logger.Error("certificate should not be obtained", slog.Any("error", err))
			return Certificate{}, err
		}

		logger.Info("attempting certificate renewal", slog.String("server_name", name))

		var newCert Certificate
		if revoked {
			newCert, err = m.forceRenew(ctx, p, spec, logger, currentCert)
		} else {
			err = m.renewStoredCert(ctx, p, spec, name, false, false, true, false, nil)
			if err == nil {
				newCert, err = m.reloadManagedCertificate(ctx, p, spec, currentCert)
			}
		}

		unblockWaiters()
		if err != nil {
			logger.Error("renewing and reloading certificate", slog.String("server_name", name), slog.Any("error", err))
		}
		return newCert, err
	}

	if timeLeft > 0 {
		bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		go renewAndReload(bgCtx, cancel)
		return currentCert, nil
	}

	fgCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	return renewAndReload(fgCtx, cancel)
}

func (m *Manager) getCertFromAnyProvider(ctx context.Context, p *Policy, hello *tls.ClientHelloInfo, logger *slog.Logger) (Certificate, error) {
	if p == nil || p.OnDemand == nil || len(p.OnDemand.Providers) == 0 {
		return Certificate{}, nil
	}

	var upstreamCert *tls.Certificate
	var err error
	for i, provider := range p.OnDemand.Providers {
		upstreamCert, err = provider.GetCertificate(ctx, hello)
		if err != nil {
			logger.Error("external certificate provider",
				slog.String("server_name", hello.ServerName),
				slog.String("provider", fmt.Sprintf("%T", provider)),
				slog.Int("provider_idx", i),
				slog.Any("error", err))
			continue
		}
		if upstreamCert != nil {
			break
		}
	}
	if err != nil {
		return Certificate{}, fmt.Errorf("external certificate provider unable to yield certificate: %w", err)
	}
	if upstreamCert == nil {
		return Certificate{}, nil
	}

	var cert Certificate
	if err = fillCertFromLeaf(&cert, *upstreamCert); err != nil {
		return Certificate{}, fmt.Errorf("external certificate provider: %s: filling cert from leaf: %w", hello.ServerName, err)
	}
	return cert, nil
}

func (m *Manager) getTLSALPNChallengeCert(ctx context.Context, clientHello *tls.ClientHelloInfo) (*tls.Certificate, bool, error) {
	// 1. Check in-process shared ChallengeRegistry first.
	if chalData, ok := m.challenges.Get(clientHello.ServerName); ok {
		if chalData.data != nil {
			if cert, ok := chalData.data.(*tls.Certificate); ok && cert != nil {
				return cert, false, nil
			}
		}
		cert, err := makeTLSALPNChallengeCert(chalData.Challenge, chalData.tlsALPNKeySource)
		if err != nil {
			return nil, false, fmt.Errorf("making TLS-ALPN challenge certificate: %w", err)
		}
		return cert, false, nil
	}

	// 2. Distributed lookup via the subject's Policy storage & issuers.
	p, err := m.policyFor(ctx, normalizedName(clientHello.ServerName))
	if err != nil {
		return nil, true, err
	}
	chalData, distributed, err := m.getDistributedChallengeInfo(ctx, p, clientHello.ServerName)
	if err != nil {
		return nil, distributed, err
	}
	cert, err := makeTLSALPNChallengeCert(chalData.Challenge, chalData.tlsALPNKeySource)
	if err != nil {
		return nil, distributed, fmt.Errorf("making TLS-ALPN challenge certificate: %w", err)
	}
	return cert, distributed, nil
}

func (m *Manager) getDistributedChallengeInfo(ctx context.Context, p *Policy, identifier string) (Challenge, bool, error) {
	storage := m.storageFor(p)
	if storage == nil {
		return Challenge{}, false, errors.New("challenge was not initiated internally and no storage is configured for distributed solving")
	}

	var chalInfo acme.Challenge
	var chalInfoBytes []byte
	var tokenKey string
	var challengeFound bool
	var tlsALPNKeySource KeyGenerator

	seen := make(map[string]struct{})
	for _, spec := range m.specsForPolicy(ctx, p) {
		for _, issuer := range spec.issuers {
			key := issuer.IssuerKey()
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}

			ds := distributedSolver{
				storage:                storage,
				storageKeyIssuerPrefix: storageKeyACMECAPrefix(key),
			}
			tokenKey = ds.challengeTokensKey(identifier)
			var err error
			chalInfoBytes, err = storage.Load(ctx, tokenKey)
			if err == nil {
				challengeFound = true
				if provider, ok := IssuerAs[TLSALPNKeySourceProvider](issuer); ok {
					tlsALPNKeySource = provider.TLSALPNKeySource()
				}
				break
			}
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return Challenge{}, false, fmt.Errorf("opening distributed challenge token file %s: %w", tokenKey, err)
		}
		if challengeFound {
			break
		}
	}

	if !challengeFound {
		return Challenge{}, false, fmt.Errorf("%w: no information found to solve challenge for identifier: %s", errNoACMEChallengeInfo, identifier)
	}
	if len(chalInfoBytes) == 0 {
		return Challenge{}, false, fmt.Errorf("decoding challenge token file %s: empty data", tokenKey)
	}
	if err := jsonUnmarshalChallenge(chalInfoBytes, &chalInfo); err != nil {
		return Challenge{}, false, fmt.Errorf("decoding challenge token file %s (corrupted?): %w", tokenKey, err)
	}
	return Challenge{Challenge: chalInfo, tlsALPNKeySource: tlsALPNKeySource}, true, nil
}

func getNameFromClientHello(p *Policy, hello *tls.ClientHelloInfo) (string, error) {
	name, err := idna.Lookup.ToASCII(strings.TrimSpace(hello.ServerName))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidSubject, err)
	}
	if name != "" {
		return name, nil
	}
	if p != nil && p.DefaultServerName != "" {
		return normalizedName(p.DefaultServerName), nil
	}
	return localIPFromConn(hello.Conn), nil
}

func remoteAddrString(hello *tls.ClientHelloInfo) string {
	if hello == nil || hello.Conn == nil || hello.Conn.RemoteAddr() == nil {
		return ""
	}
	return hello.Conn.RemoteAddr().String()
}

func logWithRemote(l *slog.Logger, hello *tls.ClientHelloInfo) *slog.Logger {
	if hello == nil || hello.Conn == nil || l == nil {
		return l
	}
	addr := hello.Conn.RemoteAddr().String()
	ip, port, err := net.SplitHostPort(addr)
	if err != nil {
		ip = addr
		port = ""
	}
	return l.With(slog.String("remote_ip", ip), slog.String("remote_port", port))
}

func localIPFromConn(c net.Conn) string {
	if c == nil {
		return ""
	}
	localAddr := c.LocalAddr().String()
	ip, _, err := net.SplitHostPort(localAddr)
	if err != nil {
		ip = localAddr
	}
	if scopeIDStart := strings.Index(ip, "%"); scopeIDStart > -1 {
		ip = ip[:scopeIDStart]
	}
	return ip
}

type certLoadWaiter struct {
	done chan struct{}
	cert Certificate
	err  error
}

const managedLoadWaitTimeout = 30 * time.Second

type managedLoad struct {
	count int
	done  chan struct{}
}

func (m *Manager) beginManagedLoad(name string) (end func()) {
	m.managedLoadsMu.Lock()
	defer m.managedLoadsMu.Unlock()
	load := m.managedLoads[name]
	if load == nil {
		load = &managedLoad{done: make(chan struct{})}
		m.managedLoads[name] = load
	}
	load.count++
	return func() {
		m.managedLoadsMu.Lock()
		defer m.managedLoadsMu.Unlock()
		close(load.done)
		load.done = make(chan struct{})
		load.count--
		if load.count == 0 {
			delete(m.managedLoads, name)
		}
	}
}

func (m *Manager) managedLoadChans(name string) (exact, wildcard <-chan struct{}) {
	m.managedLoadsMu.Lock()
	defer m.managedLoadsMu.Unlock()
	if load := m.managedLoads[name]; load != nil {
		exact = load.done
	}
	if _, parent, ok := strings.Cut(name, "."); ok {
		if load := m.managedLoads["*."+parent]; load != nil {
			wildcard = load.done
		}
	}
	return
}

type helloInfoCtxKey string

// ClientHelloInfoCtxKey is the context key for extracting *tls.ClientHelloInfo
// within an OnDemandPolicy.DecisionFunc.
const ClientHelloInfoCtxKey helloInfoCtxKey = "certmagic:ClientHelloInfo"

var errNoACMEChallengeInfo = errors.New("no active ACME challenge")

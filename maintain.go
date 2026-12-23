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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/crypto/ocsp"
)

func (m *Manager) maintainAssets(panicCount int) {
	log := m.loggerOrDefault().With(slog.String("component", "maintenance"))

	defer func() {
		if err := recover(); err != nil {
			buf := make([]byte, stackTraceBufferSize)
			buf = buf[:runtime.Stack(buf, false)]
			log.Error("panic in maintenance loop", slog.Any("panic", err), slog.String("stack", string(buf)))
			if panicCount < 10 {
				m.maintainAssets(panicCount + 1)
			}
		}
	}()

	m.optsMu.RLock()
	renewInterval := m.renewCheckInterval
	ocspInterval := m.ocspCheckInterval
	m.optsMu.RUnlock()

	renewalTicker := time.NewTicker(renewInterval)
	ocspTicker := time.NewTicker(ocspInterval)
	defer renewalTicker.Stop()
	defer ocspTicker.Stop()

	log.Info("started background certificate maintenance")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for {
		select {
		case <-renewalTicker.C:
			if err := m.RenewManagedCertificates(ctx); err != nil {
				log.Error("renewing managed certificates", slog.Any("error", err))
			}
		case <-ocspTicker.C:
			m.updateOCSPStaples(ctx)
		case <-m.stopChan:
			log.Info("stopped background certificate maintenance")
			close(m.doneChan)
			return
		}
	}
}

// RenewManagedCertificates runs one maintenance pass over all cached managed
// certificates: refreshes ARI, polls deferred optional alternate chains (MTCs),
// reloads certificates already renewed in storage by cluster peers, and queues
// renewals for certificates that are due.
//
// Crucially, PolicyForSubject is ALWAYS invoked outside cache locks.
func (m *Manager) RenewManagedCertificates(ctx context.Context) error {
	log := m.loggerOrDefault().With(slog.String("component", "maintenance"))

	// Snapshot cached managed certificates under a brief read lock.
	var managedCerts []Certificate
	var deleteQueue certList
	m.cacheMu.RLock()
	for certKey, cert := range m.cache {
		if !cert.managed {
			continue
		}
		if len(cert.Names) == 0 {
			log.Warn("certificate has no names; removing from cache", slog.String("cert_key", certKey))
			deleteQueue = append(deleteQueue, cert)
			continue
		}
		managedCerts = append(managedCerts, cert)
	}
	m.cacheMu.RUnlock()

	type certCtx struct {
		cert   Certificate
		policy *Policy
		spec   resolvedCertSpec
	}

	var renewQueue, reloadQueue, ariQueue, altQueue []certCtx
	seenRenew := make(map[string]struct{})
	addRenew := func(item certCtx) {
		if _, ok := seenRenew[item.cert.hash]; ok {
			return
		}
		seenRenew[item.cert.hash] = struct{}{}
		renewQueue = append(renewQueue, item)
	}

	now := time.Now()
	for _, cert := range managedCerts {
		p, err := m.policyFor(ctx, cert.Names[0])
		if err != nil {
			log.Error("unable to resolve policy to manage certificate",
				slog.Any("identifiers", cert.Names),
				slog.Any("error", err))
			continue
		}
		if p.OnDemand != nil {
			continue
		}
		spec := m.specForCert(ctx, p, cert)
		item := certCtx{cert: cert, policy: p, spec: spec}

		if !p.DisableARI && cert.ari.NeedsRefresh() {
			ariQueue = append(ariQueue, item)
		}

		if hasDuePendingAlternate(cert.pendingAlternates, now) {
			altQueue = append(altQueue, item)
		}

		if m.certNeedsRenewal(p, cert.Chain(), cert.ari, true) {
			storedNeedsRenew, err := m.managedCertInStorageNeedsRenewal(ctx, p, spec, cert)
			if err != nil {
				log.Warn("error checking whether stored certificate needs renewal",
					slog.Any("identifiers", cert.Names),
					slog.Any("error", err))
			} else if !storedNeedsRenew {
				reloadQueue = append(reloadQueue, item)
				continue
			}
			addRenew(item)
		}
	}

	// 1. Update ARI and queue any newly-due renewals.
	for _, item := range ariQueue {
		updated, changed, err := m.updateARI(ctx, item.policy, item.spec, item.cert, log)
		if err != nil {
			log.Error("updating ARI", slog.Any("error", err))
		}
		if changed && m.certNeedsRenewal(item.policy, updated.Chain(), updated.ari, true) {
			item.cert = updated
			addRenew(item)
		}
	}

	// 2. Poll deferred optional alternate chains (e.g., landmark-relative MTCs).
	for _, item := range altQueue {
		if err := m.pollOptionalAlternates(ctx, item.policy, item.spec, item.cert, log); err != nil {
			log.Warn("polling optional alternate chains",
				slog.Any("identifiers", item.cert.Names),
				slog.Any("error", err))
		}
	}

	// 3. Reload certificates already renewed in storage by peers.
	for _, item := range reloadQueue {
		timeLeft := time.Until(expiresAt(item.cert.Leaf))
		log.Info("certificate is due for renewal, but is already renewed in storage; reloading",
			slog.Any("identifiers", item.cert.Names),
			slog.String("spec_id", item.spec.id),
			slog.Duration("remaining", timeLeft))
		if _, err := m.reloadManagedCertificate(ctx, item.policy, item.spec, item.cert); err != nil {
			log.Error("loading renewed certificate",
				slog.Any("identifiers", item.cert.Names),
				slog.Any("error", err))
		}
	}

	// 4. Queue renewals.
	for _, item := range renewQueue {
		m.queueRenewalTask(ctx, item.policy, item.spec, item.cert)
	}

	// 5. Remove nameless/corrupt entries.
	if len(deleteQueue) > 0 {
		m.cacheMu.Lock()
		for _, cert := range deleteQueue {
			m.removeCertificateLocked(cert)
		}
		m.cacheMu.Unlock()
	}

	return nil
}

func (m *Manager) specForCert(ctx context.Context, p *Policy, cert Certificate) resolvedCertSpec {
	specs := m.specsForPolicy(ctx, p)
	for _, s := range specs {
		if s.id == cert.specID {
			return s
		}
	}
	return specs[0]
}

func hasDuePendingAlternate(pending []PendingAlternate, now time.Time) bool {
	for _, pa := range pending {
		if pa.URL != "" && (pa.NextPoll.IsZero() || !now.Before(pa.NextPoll)) {
			return true
		}
	}
	return false
}

// pollOptionalAlternates polls any due deferred optional alternate chain URLs
// (such as landmark-relative signatureless MTCs returning HTTP 202), saving
// newly available chains to storage and atomically updating the cached cert.
func (m *Manager) pollOptionalAlternates(ctx context.Context, p *Policy, spec resolvedCertSpec, cert Certificate, log *slog.Logger) error {
	env := m.issuerEnvFor(p)
	var fetcher AlternateChainFetcher
	var matchedIssuer Issuer
	for _, iss := range spec.issuers {
		if storageIssuerKey(iss, spec.id) == cert.issuerKey {
			if f, ok := IssuerAs[AlternateChainFetcher](iss); ok {
				fetcher = f
				matchedIssuer = iss
				break
			}
		}
	}
	if fetcher == nil {
		return nil
	}

	now := time.Now()
	var remaining []PendingAlternate
	var newlyFetched []CertificateChain
	updatedMeta := false

	for _, pa := range cert.pendingAlternates {
		if pa.URL == "" {
			continue
		}
		if !pa.NextPoll.IsZero() && now.Before(pa.NextPoll) {
			remaining = append(remaining, pa)
			continue
		}

		chains, err := fetcher.FetchAlternateChain(ctx, env, cert, pa.URL)
		if err != nil {
			var pendingErr *acme.CertificatePendingError
			if errors.As(err, &pendingErr) {
				next := pendingErr.RetryAfter
				if next.IsZero() || !next.After(now) {
					next = now.Add(5 * time.Minute)
				}
				remaining = append(remaining, PendingAlternate{URL: pa.URL, NextPoll: next})
				updatedMeta = true
				log.Debug("optional alternate chain still pending (HTTP 202)",
					slog.Any("identifiers", cert.Names),
					slog.String("url", pa.URL),
					slog.Time("next_poll", next))
				continue
			}
			// Transient error: retry on next tick.
			remaining = append(remaining, PendingAlternate{URL: pa.URL, NextPoll: now.Add(5 * time.Minute)})
			updatedMeta = true
			log.Warn("failed fetching optional alternate chain",
				slog.Any("identifiers", cert.Names),
				slog.String("url", pa.URL),
				slog.Any("error", err))
			continue
		}

		for i := range chains {
			chains[i].Signatureless = true
			newlyFetched = append(newlyFetched, chains[i])
		}
		updatedMeta = true
	}

	if !updatedMeta {
		return nil
	}

	// Reload authoritative resource, validate each alternate against the leaf key,
	// save updated alternates + metadata, and refresh cache.
	certRes, err := m.loadCertResource(ctx, p, matchedIssuer, spec.id, cert.Names[0], m.groundTruthStorageFor(p))
	if err != nil {
		return err
	}

	var validNew []altCertificate
	for _, alt := range newlyFetched {
		if err := validateCertificateChainPEM(alt.ChainPEM, certRes.PrivateKeyPEM, nil); err != nil {
			log.Warn("ignoring invalid optional alternate chain",
				slog.String("url", alt.URL),
				slog.Any("error", err))
			continue
		}
		pair, err := tls.X509KeyPair(alt.ChainPEM, certRes.PrivateKeyPEM)
		if err != nil {
			continue
		}
		if pair.Leaf == nil && len(pair.Certificate) > 0 {
			pair.Leaf, _ = x509.ParseCertificate(pair.Certificate[0])
		}
		if pair.Leaf != nil && len(cert.Names) > 0 {
			coversAll := true
			for _, name := range cert.Names {
				if err := pair.Leaf.VerifyHostname(name); err != nil {
					log.Warn("ignoring optional alternate chain missing requested subject",
						slog.String("url", alt.URL),
						slog.String("subject", name),
						slog.Any("error", err))
					coversAll = false
					break
				}
			}
			if !coversAll {
				continue
			}
		}
		id := altChainID(alt)
		certRes.Alternates = append(certRes.Alternates, StoredAlternate{
			ID:                id,
			URL:               alt.URL,
			TrustAnchorID:     slices.Clone(alt.TrustAnchorID),
			TrustAnchorGroups: cloneByteSlices(alt.TrustAnchorGroups),
			Signatureless:     alt.Signatureless,
		})
		certRes.loadedAlternates = append(certRes.loadedAlternates, alt)
		validNew = append(validNew, altCertificate{tlsCert: pair, chain: alt})
	}
	certRes.PendingAlternates = remaining

	if err := m.saveCertResource(ctx, p, cert.issuerKey, certRes); err != nil {
		return err
	}

	m.cacheMu.Lock()
	if current, ok := m.cache[cert.hash]; ok {
		current.alternates = append(current.alternates, validNew...)
		current.pendingAlternates = remaining
		m.cache[cert.hash] = current
	}
	m.cacheMu.Unlock()

	for _, alt := range validNew {
		log.Info("fetched optional alternate certificate chain",
			slog.Any("identifiers", cert.Names),
			slog.String("url", alt.chain.URL))
		_ = m.emit(ctx, p, Event{
			Kind:          EventAlternateFetched,
			Identifier:    cert.Names[0],
			Identifiers:   slices.Clone(cert.Names),
			SpecID:        cert.specID,
			Issuer:        cert.issuerKey,
			AlternateURL:  alt.chain.URL,
			TrustAnchorID: slices.Clone(alt.chain.TrustAnchorID),
		})
	}
	return nil
}

func (m *Manager) queueRenewalTask(ctx context.Context, p *Policy, spec resolvedCertSpec, oldCert Certificate) {
	log := m.loggerOrDefault().With(slog.String("component", "maintenance"))
	renewName := oldCert.Names[0]
	jobName := renewalJobName(renewName, spec.id)

	if !m.backoff.readyFor(jobName) {
		log.Debug("certificate is due for renewal, but renewal already failed recently; waiting for backoff",
			slog.Any("identifiers", oldCert.Names),
			slog.String("spec_id", spec.id))
		return
	}

	timeLeft := time.Until(expiresAt(oldCert.Leaf))
	log.Info("queueing certificate for renewal",
		slog.Any("identifiers", oldCert.Names),
		slog.String("spec_id", spec.id),
		slog.Duration("remaining", timeLeft))

	m.jobs.Submit(log, jobName, func() error {
		log.Info("attempting certificate renewal",
			slog.Any("identifiers", oldCert.Names),
			slog.String("spec_id", spec.id),
			slog.Duration("remaining", time.Until(expiresAt(oldCert.Leaf))))

		err := m.renewCertOnce(ctx, p, spec, renewName, false)
		if err != nil {
			if p.OnDemand != nil {
				m.cacheMu.Lock()
				m.removeCertificateLocked(oldCert)
				m.cacheMu.Unlock()
			}
			if exhausted := m.backoff.recordFailure(jobName, time.Now()); exhausted {
				log.Error("final attempt; giving up until next scheduled renewal check",
					slog.Any("identifiers", oldCert.Names),
					slog.Any("error", err))
			}
			return fmt.Errorf("%v %w", oldCert.Names, err)
		}
		m.backoff.clear(jobName)

		if _, err = m.reloadManagedCertificate(ctx, p, spec, oldCert); err != nil {
			return ErrNoRetry{fmt.Errorf("%v %w", oldCert.Names, err)}
		}
		return nil
	})
}

func (m *Manager) updateOCSPStaples(ctx context.Context) {
	logger := m.loggerOrDefault().With(slog.String("component", "maintenance"))

	type ocspUpdate struct {
		rawBytes []byte
		parsed   *ocsp.Response
	}
	type updateEntry struct {
		cert           Certificate
		certHash       string
		lastNextUpdate time.Time
		policy         *Policy
		spec           resolvedCertSpec
	}
	type renewEntry struct {
		oldCert Certificate
		policy  *Policy
		spec    resolvedCertSpec
	}

	// Snapshot cached certificates outside PolicyForSubject callbacks.
	var snapshot []Certificate
	m.cacheMu.RLock()
	for _, cert := range m.cache {
		if cert.Leaf == nil || cert.Expired() || cert.IsMTC() {
			continue
		}
		snapshot = append(snapshot, cert)
	}
	m.cacheMu.RUnlock()

	updated := make(map[string]ocspUpdate)
	var updateQueue []updateEntry
	var renewQueue []renewEntry

	for _, cert := range snapshot {
		p, err := m.policyFor(ctx, firstOrEmpty(cert.Names))
		if err != nil {
			logger.Error("unable to resolve policy for OCSP maintenance",
				slog.Any("identifiers", cert.Names),
				slog.Any("error", err))
			continue
		}
		if p.OCSP.DisableStapling {
			continue
		}
		spec := m.specForCert(ctx, p, cert)
		if certShouldBeForceRenewed(cert) {
			renewQueue = append(renewQueue, renewEntry{oldCert: cert, policy: p, spec: spec})
			continue
		}
		var lastNextUpdate time.Time
		if cert.ocsp != nil {
			lastNextUpdate = cert.ocsp.NextUpdate
			if cert.ocsp.Status != ocsp.Unknown && freshOCSP(cert.ocsp) {
				continue
			}
		}
		updateQueue = append(updateQueue, updateEntry{
			cert:           cert,
			certHash:       cert.hash,
			lastNextUpdate: lastNextUpdate,
			policy:         p,
			spec:           spec,
		})
	}

	for _, qe := range updateQueue {
		cert := qe.cert
		err := stapleOCSP(ctx, qe.policy.OCSP, m.groundTruthStorageFor(qe.policy), &cert, nil, logger)
		if err != nil {
			if cert.ocsp != nil {
				logger.Error("stapling OCSP", slog.Any("identifiers", cert.Names), slog.Any("error", err))
			}
			continue
		}

		if cert.ocsp != nil && cert.ocsp.Status == ocsp.Good && (qe.lastNextUpdate.IsZero() || qe.lastNextUpdate != cert.ocsp.NextUpdate) {
			logger.Info("advancing OCSP staple",
				slog.Any("identifiers", cert.Names),
				slog.Time("from", qe.lastNextUpdate),
				slog.Time("to", cert.ocsp.NextUpdate))
			updated[qe.certHash] = ocspUpdate{rawBytes: cert.Certificate.OCSPStaple, parsed: cert.ocsp}
		}

		if certShouldBeForceRenewed(cert) {
			certCopy := cert
			_ = m.emit(ctx, qe.policy, Event{
				Kind:             EventCertOCSPRevoked,
				Identifiers:      slices.Clone(cert.Names),
				Certificate:      &certCopy,
				RevocationReason: cert.ocsp.RevocationReason,
				RevokedAt:        cert.ocsp.RevokedAt,
			})
			renewQueue = append(renewQueue, renewEntry{oldCert: cert, policy: qe.policy, spec: qe.spec})
		}
	}

	for certKey, update := range updated {
		m.cacheMu.Lock()
		if cert, ok := m.cache[certKey]; ok {
			cert.ocsp = update.parsed
			cert.Certificate.OCSPStaple = update.rawBytes
			m.cache[certKey] = cert
		}
		m.cacheMu.Unlock()
	}

	for _, renew := range renewQueue {
		if _, err := m.forceRenew(ctx, renew.policy, renew.spec, logger, renew.oldCert); err != nil {
			logger.Info("forcefully renewing certificate due to REVOKED status",
				slog.Any("identifiers", renew.oldCert.Names),
				slog.Any("error", err))
		}
	}
}

func storedARIIsNewer(cert Certificate, storedCert acme.Certificate) (bool, acme.RenewalInfo) {
	if storedCert.RenewalInfo == nil || storedCert.RenewalInfo.RetryAfter == nil {
		return false, acme.RenewalInfo{}
	}
	if (!cert.ari.HasWindow() && storedCert.RenewalInfo.HasWindow()) ||
		(cert.ari.RetryAfter == nil || storedCert.RenewalInfo.RetryAfter.After(*cert.ari.RetryAfter)) {
		return true, *storedCert.RenewalInfo
	}
	return false, acme.RenewalInfo{}
}

func (m *Manager) loadStoredACMECertificateMetadata(ctx context.Context, p *Policy, cert Certificate) (CertificateResource, acme.Certificate, error) {
	metaBytes, err := m.storageFor(p).Load(ctx, StorageKeys.SiteMeta(cert.issuerKey, cert.Names[0]))
	if err != nil {
		return CertificateResource{}, acme.Certificate{}, fmt.Errorf("loading cert metadata: %w", err)
	}
	var certRes CertificateResource
	if err = json.Unmarshal(metaBytes, &certRes); err != nil {
		return CertificateResource{}, acme.Certificate{}, fmt.Errorf("unmarshaling cert metadata: %w", err)
	}
	var acmeCert acme.Certificate
	if len(certRes.IssuerData) > 0 {
		if err = json.Unmarshal(certRes.IssuerData, &acmeCert); err != nil {
			return certRes, acme.Certificate{}, fmt.Errorf("unmarshaling ACME issuer metadata: %w", err)
		}
	}
	return certRes, acmeCert, nil
}

func (m *Manager) updateARI(ctx context.Context, p *Policy, spec resolvedCertSpec, cert Certificate, logger *slog.Logger) (updatedCert Certificate, changed bool, err error) {
	logger = logger.With(
		slog.Any("identifiers", cert.Names),
		slog.String("hash", cert.hash),
		slog.String("ari_unique_id", cert.ari.UniqueIdentifier),
		slog.Time("expiration", expiresAt(cert.Leaf)))

	updatedCert = cert
	oldARI := cert.ari
	storage := m.storageFor(p)
	env := m.issuerEnvFor(p)

	lockName := "ari_" + cert.ari.UniqueIdentifier
	if _, ok := storage.(TryLocker); ok {
		ok, err := m.locks.tryAcquire(ctx, storage, lockName)
		if err != nil {
			return cert, false, fmt.Errorf("unable to obtain ARI lock: %w", err)
		}
		if !ok {
			logger.Debug("ARI lock already taken")
			return cert, false, nil
		}
	} else if err := m.locks.acquire(ctx, storage, lockName); err != nil {
		return cert, false, fmt.Errorf("unable to obtain ARI lock: %w", err)
	}
	defer func() {
		if err := m.locks.release(ctx, storage, lockName); err != nil {
			logger.Error("unable to release ARI lock", slog.Any("error", err))
		}
	}()

	storedRes, storedCert, err := m.loadStoredACMECertificateMetadata(ctx, p, cert)

	if err == nil && (storedCert.RenewalInfo == nil || storedCert.RenewalInfo.UniqueIdentifier != cert.ari.UniqueIdentifier) {
		newCert, loadErr := m.loadManagedCertificate(ctx, p, spec, cert.Names[0], m.groundTruthStorageFor(p))
		if loadErr != nil {
			return cert, false, fmt.Errorf("loading certificate from storage that may have replaced ours: %w", loadErr)
		}
		if newCert.hash != cert.hash {
			if m.certNeedsRenewal(p, newCert.Chain(), newCert.ari, false) {
				return cert, false, nil
			}
			logger.Info("certificate was replaced in storage; using that one")
			m.replaceCertificate(cert, newCert)
			return newCert, false, nil
		}
	}

	gotNewARI, newARI := storedARIIsNewer(cert, storedCert)

	defer func() {
		changed = !newARI.SameWindow(oldARI)
		if changed {
			logger.Warn("ARI window or selected renewal time changed",
				slog.Time("prev_start", oldARI.SuggestedWindow.Start),
				slog.Time("next_start", newARI.SuggestedWindow.Start),
				slog.Time("prev_end", oldARI.SuggestedWindow.End),
				slog.Time("next_end", newARI.SuggestedWindow.End),
				slog.Time("prev_selected_time", oldARI.SelectedTime),
				slog.Time("next_selected_time", newARI.SelectedTime),
				slog.String("explanation_url", newARI.ExplanationURL))
		}
	}()

	if err == nil && gotNewARI {
		m.cacheMu.Lock()
		var ok bool
		updatedCert, ok = m.cache[cert.hash]
		if !ok {
			m.cacheMu.Unlock()
			updatedCert = cert
			updatedCert.ari = newARI
			return
		}
		updatedCert.ari = newARI
		m.cache[cert.hash] = updatedCert
		m.cacheMu.Unlock()
		logger.Info("reloaded ARI with newer one in storage", slog.Time("selected_time", newARI.SelectedTime))
		return
	}

	if err != nil {
		logger.Error("error while checking storage for updated ARI; querying CA", slog.Any("error", err))
	}

	for _, iss := range spec.issuers {
		if storageIssuerKey(iss, spec.id) != cert.issuerKey {
			continue
		}
		ariGetter, ok := IssuerAs[RenewalInfoGetter](iss)
		if !ok {
			continue
		}
		newARI, err = ariGetter.GetRenewalInfo(ctx, env, cert)
		if err != nil {
			logger.Error("failed updating renewal info from ACME CA",
				slog.String("issuer_key", cert.issuerKey),
				slog.Any("error", err))
			continue
		}

		if newARI.SameWindow(oldARI) && !oldARI.SelectedTime.IsZero() {
			newARI.SelectedTime = oldARI.SelectedTime
		}

		m.cacheMu.Lock()
		updatedCert, ok = m.cache[cert.hash]
		if !ok {
			m.cacheMu.Unlock()
			updatedCert = cert
			updatedCert.ari = newARI
			return
		}
		updatedCert.ari = newARI
		m.cache[cert.hash] = updatedCert
		m.cacheMu.Unlock()

		var certData acme.Certificate
		storedRes, certData, err = m.loadStoredACMECertificateMetadata(ctx, p, cert)
		if err != nil {
			err = fmt.Errorf("got new ARI from %s, but failed loading stored certificate metadata: %w", cert.issuerKey, err)
			return
		}
		certData.RenewalInfo = &newARI
		certDataBytes, err := json.Marshal(certData)
		if err != nil {
			return updatedCert, false, fmt.Errorf("marshaling certificate ACME metadata: %w", err)
		}
		storedRes.SANs = cert.Names
		storedRes.IssuerData = certDataBytes
		certResBytes, err := json.MarshalIndent(storedRes, "", "\t")
		if err != nil {
			return updatedCert, false, fmt.Errorf("re-encoding certificate metadata: %w", err)
		}
		if err = storage.Store(ctx, StorageKeys.SiteMeta(cert.issuerKey, cert.Names[0]), certResBytes); err != nil {
			return updatedCert, false, fmt.Errorf("storing updated ARI metadata: %w", err)
		}

		logger.Info("updated and stored ACME renewal information",
			slog.Time("selected_time", newARI.SelectedTime),
			slog.String("explanation_url", newARI.ExplanationURL))
		return updatedCert, changed, nil
	}

	err = fmt.Errorf("could not update ACME renewal info: no matching RenewalInfoGetter issuer configured for %s", cert.issuerKey)
	return
}

// CleanStorageOptions specifies how to clean up a storage unit.
type CleanStorageOptions struct {
	Logger                 *slog.Logger
	InstanceID             string
	Interval               time.Duration
	OCSPStaples            bool
	ExpiredCerts           bool
	ExpiredCertGracePeriod time.Duration
}

// CleanStorage removes expired OCSP staples and expired certificates from storage.
func CleanStorage(ctx context.Context, storage Storage, opts CleanStorageOptions) error {
	const (
		lockName   = "storage_clean"
		storageKey = "last_clean.json"
	)

	if opts.Logger == nil {
		opts.Logger = slog.Default().With(slog.String("component", "clean_storage"))
	}
	logger := opts.Logger.With(slog.Any("storage", storage))
	lt := newLockTracker()

	if err := lt.acquire(ctx, storage, lockName); err != nil {
		return fmt.Errorf("unable to acquire %s lock: %w", lockName, err)
	}
	defer func() {
		if err := lt.release(ctx, storage, lockName); err != nil {
			logger.Error("unable to release lock", slog.Any("error", err))
		}
	}()

	if opts.Interval > 0 {
		lastCleanBytes, err := storage.Load(ctx, storageKey)
		if !errors.Is(err, fs.ErrNotExist) {
			if err != nil {
				return fmt.Errorf("loading last clean timestamp: %w", err)
			}
			var lastClean lastCleanPayload
			if err := json.Unmarshal(lastCleanBytes, &lastClean); err != nil {
				return fmt.Errorf("decoding last clean data: %w", err)
			}
			lastTLSClean := lastClean["tls"]
			if time.Since(lastTLSClean.Timestamp) < opts.Interval {
				nextTime := time.Now().Add(opts.Interval)
				logger.Info("storage cleaning happened too recently; skipping for now",
					slog.String("instance", lastTLSClean.InstanceID),
					slog.Time("try_again", nextTime))
				return nil
			}
		}
	}

	logger.Info("cleaning storage unit")

	if opts.OCSPStaples {
		if err := deleteOldOCSPStaples(ctx, storage, logger); err != nil {
			logger.Error("deleting old OCSP staples", slog.Any("error", err))
		}
	}
	if opts.ExpiredCerts {
		if err := deleteExpiredCerts(ctx, lt, storage, logger, opts.ExpiredCertGracePeriod); err != nil {
			logger.Error("deleting expired certificates", slog.Any("error", err))
		}
	}

	lastCleanBytes, err := json.Marshal(lastCleanPayload{
		"tls": lastCleaned{
			Timestamp:  time.Now(),
			InstanceID: opts.InstanceID,
		},
	})
	if err != nil {
		return fmt.Errorf("encoding last cleaned info: %w", err)
	}
	if err := storage.Store(ctx, storageKey, lastCleanBytes); err != nil {
		return fmt.Errorf("storing last clean info: %w", err)
	}
	return nil
}

type lastCleanPayload map[string]lastCleaned

type lastCleaned struct {
	Timestamp  time.Time `json:"timestamp"`
	InstanceID string    `json:"instance_id,omitempty"`
}

func deleteOldOCSPStaples(ctx context.Context, storage Storage, logger *slog.Logger) error {
	ocspKeys, err := storage.List(ctx, prefixOCSP, false)
	if err != nil {
		return nil
	}
	for _, key := range ocspKeys {
		if err := ctx.Err(); err != nil {
			return err
		}
		ocspBytes, err := storage.Load(ctx, key)
		if err != nil {
			logger.Error("unable to load OCSP staple file", slog.Any("error", err))
			continue
		}
		resp, err := ocsp.ParseResponse(ocspBytes, nil)
		if err != nil || time.Now().After(resp.NextUpdate) {
			if err := storage.Delete(ctx, key); err != nil {
				logger.Error("purging stale OCSP staple file", slog.String("storage_key", key), slog.Any("error", err))
			}
		}
	}
	return nil
}

func deleteExpiredCerts(ctx context.Context, lt *lockTracker, storage Storage, logger *slog.Logger, gracePeriod time.Duration) error {
	issuerKeys, err := storage.List(ctx, prefixCerts, false)
	if err != nil {
		return nil
	}

	for _, issuerKey := range issuerKeys {
		siteKeys, err := storage.List(ctx, issuerKey, false)
		if err != nil {
			logger.Error("listing contents", slog.String("issuer_key", issuerKey), slog.Any("error", err))
			continue
		}

		for _, siteKey := range siteKeys {
			if err := ctx.Err(); err != nil {
				return err
			}
			siteAssets, err := storage.List(ctx, siteKey, false)
			if err != nil {
				logger.Error("listing site contents", slog.String("site_key", siteKey), slog.Any("error", err))
				continue
			}

			for _, assetKey := range siteAssets {
				if err := ctx.Err(); err != nil {
					return err
				}
				if path.Ext(assetKey) != ".crt" {
					continue
				}

				certFile, err := storage.Load(ctx, assetKey)
				if err != nil {
					return fmt.Errorf("loading certificate file %s: %w", assetKey, err)
				}
				block, _ := pem.Decode(certFile)
				if block == nil || block.Type != "CERTIFICATE" {
					return fmt.Errorf("certificate file %s does not contain PEM-encoded certificate", assetKey)
				}
				cert, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return fmt.Errorf("certificate file %s is malformed: %w", assetKey, err)
				}

				if time.Since(expiresAt(cert)) >= gracePeriod {
					if err := cleanupExpiredCertAsset(ctx, lt, storage, logger, assetKey, cert, certFile); err != nil {
						return err
					}
				}
			}

			siteAssets, err = storage.List(ctx, siteKey, false)
			if err != nil {
				continue
			}
			if len(siteAssets) == 0 {
				if err := deleteEmptySiteFolder(ctx, lt, storage, logger, siteKey); err != nil {
					return fmt.Errorf("deleting empty site folder %s: %w", siteKey, err)
				}
			}
		}
	}
	return nil
}

func deleteEmptySiteFolder(ctx context.Context, lt *lockTracker, storage Storage, logger *slog.Logger, siteKey string) error {
	return withStorageFolderLock(ctx, lt, storage, logger, siteKey, func() error {
		assets, err := storage.List(ctx, siteKey, false)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("listing site folder: %w", err)
		}
		if len(assets) > 0 {
			return nil
		}
		logger.Info("deleting site folder because key is empty", slog.String("site_key", siteKey))
		return storage.Delete(ctx, siteKey)
	})
}

func cleanupExpiredCertAsset(ctx context.Context, lt *lockTracker, storage Storage, logger *slog.Logger, assetKey string, cert *x509.Certificate, observed []byte) error {
	folder := path.Dir(assetKey)
	return withStorageFolderLock(ctx, lt, storage, logger, folder, func() error {
		current, err := storage.Load(ctx, assetKey)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reloading certificate %s: %w", assetKey, err)
		}
		if !bytes.Equal(current, observed) {
			return nil
		}

		logger.Info("certificate expired beyond grace period; cleaning up",
			slog.String("asset_key", assetKey),
			slog.Duration("expired_for", time.Since(expiresAt(cert))))
		base := strings.TrimSuffix(assetKey, ".crt")

		// Remove any additive alternate chain files (<base>.alt.*.pem) too.
		if assets, err := storage.List(ctx, folder, false); err == nil {
			altPrefix := base + ".alt."
			for _, k := range assets {
				if strings.HasPrefix(k, altPrefix) && strings.HasSuffix(k, ".pem") {
					if delErr := storage.Delete(ctx, k); delErr != nil && !errors.Is(delErr, fs.ErrNotExist) {
						logger.Error("deleting expired alternate chain asset", slog.String("asset_key", k), slog.Any("error", delErr))
					}
				}
			}
		}

		for _, key := range []string{base + ".json", base + ".key", assetKey} {
			if err := storage.Delete(ctx, key); err != nil && !errors.Is(err, fs.ErrNotExist) {
				logger.Error("deleting expired certificate asset", slog.String("asset_key", key), slog.Any("error", err))
				break
			}
		}
		return nil
	})
}

func (m *Manager) forceRenew(ctx context.Context, p *Policy, spec resolvedCertSpec, logger *slog.Logger, cert Certificate) (Certificate, error) {
	if cert.ocsp != nil && cert.ocsp.Status == ocsp.Revoked {
		logger.Warn("OCSP status for managed certificate is REVOKED; replacing",
			slog.Any("identifiers", cert.Names),
			slog.Time("expiration", expiresAt(cert.Leaf)))
	} else {
		logger.Warn("forcefully renewing certificate",
			slog.Any("identifiers", cert.Names),
			slog.Time("expiration", expiresAt(cert.Leaf)))
	}

	renewName := cert.Names[0]
	var obtainInsteadOfRenew bool
	if cert.ocsp != nil && cert.ocsp.RevocationReason == acme.ReasonKeyCompromise {
		if err := m.moveCompromisedPrivateKey(ctx, p, cert, logger); err != nil {
			logger.Error("could not remove compromised private key from use",
				slog.Any("identifiers", cert.Names),
				slog.String("issuer_key", cert.issuerKey),
				slog.Any("error", err))
		}
		obtainInsteadOfRenew = true
	}

	var err error
	if obtainInsteadOfRenew {
		err = m.obtainSpec(ctx, p, spec, renewName, true, false)
	} else {
		err = m.renewStoredCert(ctx, p, spec, renewName, true, false, true, false, nil)
	}
	if err != nil {
		if cert.ocsp != nil && cert.ocsp.Status == ocsp.Revoked {
			logger.Error("unable to replace revoked certificate; removing from cache",
				slog.Any("identifiers", cert.Names),
				slog.Any("error", err))
			m.cacheMu.Lock()
			m.removeCertificateLocked(cert)
			m.cacheMu.Unlock()
		}
		return cert, fmt.Errorf("unable to forcefully get new certificate for %v: %w", cert.Names, err)
	}
	return m.reloadManagedCertificate(ctx, p, spec, cert)
}

func (m *Manager) moveCompromisedPrivateKey(ctx context.Context, p *Policy, cert Certificate, logger *slog.Logger) error {
	storage := m.storageFor(p)
	gt := m.groundTruthStorageFor(p)
	privKeyStorageKey := StorageKeys.SitePrivateKey(cert.issuerKey, cert.Names[0])

	privKeyPEM, err := storage.Load(ctx, privKeyStorageKey)
	if err != nil {
		return err
	}

	compromisedKey := privKeyStorageKey + ".compromised"
	if err := storage.Store(ctx, compromisedKey, privKeyPEM); err != nil {
		_ = gt.Delete(ctx, privKeyStorageKey)
		return err
	}
	if err := gt.Delete(ctx, privKeyStorageKey); err != nil {
		return err
	}
	logger.Info("removed certificate's compromised private key from use",
		slog.String("storage_path", compromisedKey),
		slog.Any("identifiers", cert.Names),
		slog.String("issuer_key", cert.issuerKey))
	return nil
}

func certShouldBeForceRenewed(cert Certificate) bool {
	return cert.managed &&
		len(cert.Names) > 0 &&
		cert.ocsp != nil &&
		cert.ocsp.Status == ocsp.Revoked
}

type certList []Certificate

const (
	// DefaultRenewCheckInterval is how often background maintenance checks
	// certificates for expiration, ARI updates, and optional alternates.
	DefaultRenewCheckInterval = 10 * time.Minute

	// DefaultRenewalWindowRatio is the fraction of lifetime at the end of a
	// certificate's validity during which it is renewed (default 1/3).
	DefaultRenewalWindowRatio = 1.0 / 3.0

	// DefaultOCSPCheckInterval is how often OCSP staples are checked.
	DefaultOCSPCheckInterval = 1 * time.Hour
)

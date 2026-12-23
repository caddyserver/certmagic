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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/net/idna"
)

// Renew renews the managed certificate for name. By default it renews in
// storage only when due (or immediately when [WithForce] is passed).
//
// Pass [WithLiveCache] to force a single non-interactive renewal of an
// already-cached managed certificate and atomically swap it into the in-memory
// cache before returning (deduplicating concurrent calls for the same slot).
func (m *Manager) Renew(ctx context.Context, name string, opts ...RenewOption) (Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cfg renewOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	normName, err := idna.ToASCII(normalizedName(name))
	if err != nil {
		return Certificate{}, err
	}
	if err := ctx.Err(); err != nil {
		return Certificate{}, err
	}

	p, err := m.policyFor(ctx, normName)
	if err != nil {
		return Certificate{}, err
	}

	specs := m.specsForPolicy(ctx, p)
	var targetSpec resolvedCertSpec
	found := false
	for _, s := range specs {
		if cfg.hasSpecID {
			if s.id == cfg.specID {
				targetSpec = s
				found = true
				break
			}
		} else if s.id == "" {
			targetSpec = s
			found = true
			break
		}
	}
	if !found {
		return Certificate{}, fmt.Errorf("unknown certificate spec ID %q", cfg.specID)
	}

	if cfg.liveCache {
		return m.renewManagedLive(ctx, p, targetSpec, normName, cfg)
	}

	if len(targetSpec.issuers) == 0 {
		return Certificate{}, fmt.Errorf("no issuers configured; impossible to renew or check existing certificate in storage")
	}

	log := m.loggerOrDefault().With(slog.String("component", "renew"))
	transformed := m.transformSubject(ctx, p, log, normName)

	err = m.renewStoredCert(ctx, p, targetSpec, transformed, cfg.force, cfg.rotateKey, cfg.async, cfg.interactive, nil)
	if err != nil {
		return Certificate{}, err
	}
	return Certificate{}, nil
}

func (m *Manager) renewManagedLive(ctx context.Context, p *Policy, spec resolvedCertSpec, name string, cfg renewOptions) (Certificate, error) {
	if err := m.checkIfCertShouldBeObtained(ctx, p, name, false); err != nil {
		return Certificate{}, err
	}

	slot := certSlot{subject: name, specID: spec.id}

	m.cacheMu.Lock()
	if r := m.renewals[slot]; r != nil {
		m.cacheMu.Unlock()
		if r.rotateKey != cfg.rotateKey {
			return Certificate{}, fmt.Errorf("another renewal policy is active for %q", name)
		}
		select {
		case <-ctx.Done():
			return Certificate{}, ctx.Err()
		case <-r.done:
			return r.cert, r.err
		}
	}

	var matched []Certificate
	for _, h := range m.cacheIndex[name] {
		c := m.cache[h]
		if c.managed && c.specID == spec.id {
			matched = append(matched, c)
		}
	}
	if len(matched) != 1 {
		m.cacheMu.Unlock()
		return Certificate{}, fmt.Errorf("expected one managed certificate cached for %q (spec %q), found %d", name, spec.id, len(matched))
	}

	r := &managedRenewal{
		mgr:       m,
		slot:      slot,
		rotateKey: cfg.rotateKey,
		old:       matched[0],
		done:      make(chan struct{}),
		err:       errors.New("renewal did not complete"),
	}
	m.renewals[slot] = r
	m.cacheMu.Unlock()

	defer func() {
		m.cacheMu.Lock()
		delete(m.renewals, slot)
		close(r.done)
		m.cacheMu.Unlock()
	}()

	r.err = m.renewStoredCert(ctx, p, spec, name, true, cfg.rotateKey, false, false, r)
	if r.err != nil {
		r.cert = Certificate{}
	}
	return r.cert, r.err
}

// renewCertOnce makes a single, non-interactive renewal attempt for name/spec.
func (m *Manager) renewCertOnce(ctx context.Context, p *Policy, spec resolvedCertSpec, name string, force bool) error {
	log := m.loggerOrDefault().With(slog.String("component", "renew"))
	name = m.transformSubject(ctx, p, log, name)
	return m.renewStoredCert(ctx, p, spec, name, force, false, false, false, nil)
}

func (m *Manager) renewStoredCert(ctx context.Context, p *Policy, spec resolvedCertSpec, name string, force, rotateKey, retry, interactive bool, live *managedRenewal) error {
	log := m.loggerOrDefault().With(slog.String("component", "renew"))
	if err := m.checkStorage(ctx, p); err != nil {
		return fmt.Errorf("failed storage check: %w - storage is probably misconfigured", err)
	}

	storage := m.storageFor(p)
	env := m.issuerEnvFor(p)

	lockKey := m.lockKey(certIssueLockOp, name)
	log.Info("acquiring lock", slog.String("identifier", name), slog.String("spec_id", spec.id))
	if err := m.locks.acquire(ctx, storage, lockKey); err != nil {
		return fmt.Errorf("unable to acquire lock %q: %w", lockKey, err)
	}
	defer func() {
		log.Info("releasing lock", slog.String("identifier", name), slog.String("spec_id", spec.id))
		if err := m.locks.release(ctx, storage, lockKey); err != nil {
			log.Error("unable to unlock",
				slog.String("identifier", name),
				slog.String("lock_key", lockKey),
				slog.Any("error", err))
		}
	}()
	log.Info("lock acquired", slog.String("identifier", name), slog.String("spec_id", spec.id))

	var missingInStorage bool
	f := func(ctx context.Context, attempt int) error {
		if err := m.renewLockLease(ctx, storage, lockKey, attempt); err != nil {
			return fmt.Errorf("unable to renew lock lease %q: %w", lockKey, err)
		}

		certRes, err := m.loadCertResourceAnyIssuer(ctx, p, spec, name, m.groundTruthStorageFor(p))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				missingInStorage = true
				return ErrNoRetry{err}
			}
			return err
		}

		timeLeft, leaf, needsRenew := m.managedCertNeedsRenewal(p, certRes, false)
		if !needsRenew {
			if force {
				log.Info("certificate does not need to be renewed, but renewal is being forced",
					slog.String("identifier", name),
					slog.String("spec_id", spec.id),
					slog.Duration("remaining", timeLeft))
			} else {
				log.Info("certificate appears to have been renewed already",
					slog.String("identifier", name),
					slog.String("spec_id", spec.id),
					slog.Duration("remaining", timeLeft))
				return nil
			}
		}

		log.Info("renewing certificate",
			slog.String("identifier", name),
			slog.String("spec_id", spec.id),
			slog.Duration("remaining", timeLeft))

		if err := m.emit(ctx, p, Event{
			Kind:       EventCertObtaining,
			Renewal:    true,
			Identifier: name,
			SpecID:     spec.id,
			Forced:     force,
			Remaining:  timeLeft,
			Issuer:     certRes.issuerKey,
		}); err != nil {
			return fmt.Errorf("renewing certificate aborted by event handler: %w", err)
		}

		var privateKey crypto.Signer
		reusedKey := false
		if p.ReusePrivateKeys && !rotateKey {
			decoded, err := PEMDecodePrivateKey(certRes.PrivateKeyPEM)
			if err != nil {
				return err
			}
			if keyMatchesSource(decoded, spec.keySource) {
				privateKey = decoded
				reusedKey = true
			} else {
				log.Info("stored private key does not match configured key source; generating new key",
					slog.String("identifier", name),
					slog.String("spec_id", spec.id))
			}
		}
		if !reusedKey {
			genKey, err := spec.keySource.GenerateKey()
			if err != nil {
				return err
			}
			signer, ok := genKey.(crypto.Signer)
			if !ok {
				return fmt.Errorf("generated key %T does not implement crypto.Signer", genKey)
			}
			privateKey = signer
			certRes.PrivateKeyPEM, err = PEMEncodePrivateKey(privateKey)
			if err != nil {
				return err
			}
		}

		csr, err := GenerateCSR(privateKey, []string{name})
		if err != nil {
			return err
		}

		var replaces *x509.Certificate
		var replacesCA, replacesAccount string
		if !p.DisableARI {
			if acmeData, err := certRes.getACMEData(); err == nil && acmeData.CA != "" {
				replaces = leaf
				replacesCA = acmeData.CA
				replacesAccount = acmeData.Account
			}
		}

		var issuedCert *IssuedCertificate
		var issuerUsed Issuer
		var issuerKeys []string
		for _, issuer := range spec.issuers {
			issKey := storageIssuerKey(issuer, spec.id)
			issuerKeys = append(issuerKeys, issKey)

			if prechecker, ok := IssuerAs[PreChecker](issuer); ok {
				err = prechecker.PreCheck(ctx, env, []string{name}, interactive)
				if err != nil {
					log.Error("issuer precheck failed",
						slog.String("identifier", name),
						slog.String("issuer_key", issKey),
						slog.Any("error", err))
					continue
				}
			}

			req := IssueRequest{
				Identifiers:     []string{name},
				PrivateKey:      privateKey,
				CSR:             csr,
				Replaces:        replaces,
				ReplacesCA:      replacesCA,
				ReplacesAccount: replacesAccount,
				Attempt:         attempt,
				Interactive:     interactive,
				Env:             env,
			}
			issuedCert, err = issuer.Issue(ctx, req)
			if err == nil {
				err = ValidateIssuedCertificate(issuedCert, certRes.PrivateKeyPEM, csr)
			}
			if err == nil {
				issuerUsed = issuer
				break
			}

			errToLog := err
			var problem acme.Problem
			if errors.As(err, &problem) {
				errToLog = problem
			}
			log.Error("could not get certificate from issuer",
				slog.String("identifier", name),
				slog.String("issuer_key", issKey),
				slog.Any("error", errToLog))
		}
		if err != nil {
			_ = m.emit(ctx, p, Event{
				Kind:       EventCertFailed,
				Renewal:    true,
				Identifier: name,
				SpecID:     spec.id,
				Remaining:  timeLeft,
				Issuers:    issuerKeys,
				Error:      err,
			})
			return fmt.Errorf("[%s] Renew: %w", name, err)
		}

		issKey := storageIssuerKey(issuerUsed, spec.id)
		newCertRes := buildCertificateResource(namesFromCSR(csr), issuedCert, certRes.PrivateKeyPEM, issKey, spec.id, log)

		if live != nil {
			live.cert, err = m.managedCertificateFromResource(ctx, p, name, spec.id, newCertRes)
			if err != nil {
				return err
			}
			if err := live.checkReplacement(name); err != nil {
				return err
			}
		}

		if err := m.saveCertResource(ctx, p, issKey, newCertRes); err != nil {
			return fmt.Errorf("[%s] Renew: saving assets: %w", name, err)
		}

		if live != nil {
			if err := live.install(name); err != nil {
				return err
			}
		}

		log.Info("certificate renewed successfully",
			slog.String("identifier", name),
			slog.String("issuer_key", issKey),
			slog.String("spec_id", spec.id))

		certKey := newCertRes.NamesKey()
		_ = m.emit(ctx, p, Event{
			Kind:            EventCertObtained,
			Renewal:         true,
			Remaining:       timeLeft,
			Identifier:      name,
			SpecID:          spec.id,
			Issuer:          issKey,
			StoragePath:     StorageKeys.CertsSitePrefix(issKey, certKey),
			PrivateKeyPath:  StorageKeys.SitePrivateKey(issKey, certKey),
			CertificatePath: StorageKeys.SiteCert(issKey, certKey),
			MetadataPath:    StorageKeys.SiteMeta(issKey, certKey),
			CSRPEM: pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE REQUEST",
				Bytes: csr.Raw,
			}),
		})

		return nil
	}

	var err error
	if retry {
		err = doWithRetry(ctx, log, f)
	} else {
		err = f(ctx, 0)
	}
	if missingInStorage && live == nil {
		log.Info("certificate resources not found in storage while renewing (may have been cleaned up); obtaining a new certificate instead",
			slog.String("identifier", name),
			slog.String("spec_id", spec.id))
		return m.obtainCertWithLock(ctx, p, spec, m.loggerOrDefault().With(slog.String("component", "obtain")), name, lockKey, retry, interactive)
	}
	return err
}

type managedRenewal struct {
	mgr       *Manager
	slot      certSlot
	rotateKey bool
	old       Certificate
	done      chan struct{}

	cert Certificate
	err  error
}

func (r *managedRenewal) checkReplacement(name string) error {
	leaf := r.cert.Leaf
	if bytes.Equal(leaf.Raw, r.old.Leaf.Raw) {
		return fmt.Errorf("issuer returned the existing certificate for %q", name)
	}
	if r.rotateKey && bytes.Equal(leaf.RawSubjectPublicKeyInfo, r.old.Leaf.RawSubjectPublicKeyInfo) {
		return fmt.Errorf("renewal did not rotate the key for %q", name)
	}
	if time.Now().Before(leaf.NotBefore) || r.cert.Expired() {
		return fmt.Errorf("replacement certificate for %q is outside its validity period", name)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		return fmt.Errorf("replacement certificate for %q: %v", name, err)
	}
	for _, san := range r.cert.Names {
		if strings.EqualFold(san, name) {
			return nil
		}
	}
	return fmt.Errorf("replacement certificate lacks exact name %q", name)
}

func (r *managedRenewal) install(name string) error {
	m := r.mgr
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	current, ok := m.cache[r.old.hash]
	if !ok {
		for _, h := range m.cacheIndex[name] {
			if c := m.cache[h]; c.managed && c.specID == r.slot.specID {
				current = c
				ok = true
				break
			}
		}
	}
	if !ok || !current.managed {
		return fmt.Errorf("renewed certificate saved but original certificate left the cache")
	}
	m.removeCertificateLocked(current)
	m.unsyncedCacheCertificate(r.cert)
	return nil
}

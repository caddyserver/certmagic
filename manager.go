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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	weakrand "math/rand/v2"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/crypto/ocsp"
	"golang.org/x/net/idna"
)

// Options configures a new [Manager]. Its zero value is valid and uses sensible
// defaults (local FileStorage, ECDSA P-384, Let's Encrypt production ACME).
type Options struct {
	// Storage is the default authoritative storage backend.
	// If nil, a local FileStorage in the user's data directory is used.
	Storage Storage

	// LocalCache is an optional node-local Storage used as a read-through cache
	// in front of Storage for certificate assets.
	LocalCache Storage

	// Challenges is an optional in-process challenge registry. Pass the same
	// *ChallengeRegistry to multiple Managers in one process (for example,
	// Caddy's TLS app and admin server) so they can share HTTP-01 and
	// TLS-ALPN-01 challenge solving without process globals.
	// If nil, a private ChallengeRegistry is created for this Manager.
	Challenges *ChallengeRegistry

	// Policy is the default certificate management policy used whenever
	// PolicyForSubject is nil (or returns nil, nil).
	Policy Policy

	// PolicyForSubject optionally selects a dynamic Policy per subject (e.g.
	// for multi-tenant servers like Caddy). It is always invoked OUTSIDE
	// cache locks and may be updated atomically via [Manager.Reconfigure].
	PolicyForSubject func(ctx context.Context, subject string) (*Policy, error)

	// Capacity is the maximum number of certificates to keep in memory.
	// 0 means unlimited.
	Capacity int

	// RenewCheckInterval is how often background maintenance checks cached
	// managed certificates for renewal, ARI updates, and optional alternates.
	// Zero uses DefaultRenewCheckInterval (10 minutes).
	RenewCheckInterval time.Duration

	// OCSPCheckInterval is how often background maintenance checks OCSP staples.
	// Zero uses DefaultOCSPCheckInterval (1 hour).
	OCSPCheckInterval time.Duration

	// DisableMaintenance disables the background maintenance goroutine.
	// Useful for short-lived CLI commands or deterministic tests.
	DisableMaintenance bool

	// Logger is the structured logger for this Manager. Defaults to slog.Default().
	Logger *slog.Logger
}

// ReconfigureOptions specifies atomic hot-reload updates for a running [Manager]
// without dropping the warm in-memory certificate cache.
type ReconfigureOptions struct {
	// Storage, if non-nil, replaces the default authoritative Storage.
	Storage Storage

	// LocalCache, if non-nil, replaces the default LocalCache.
	// Set ClearLocalCache to explicitly remove it.
	LocalCache      Storage
	ClearLocalCache bool

	// Policy, if non-nil, replaces the default static Policy.
	Policy *Policy

	// PolicyForSubject, if non-nil, replaces the dynamic policy selector.
	// Set ClearPolicyForSubject to explicitly remove it.
	PolicyForSubject      func(ctx context.Context, subject string) (*Policy, error)
	ClearPolicyForSubject bool

	// Capacity, if non-nil, updates the in-memory cache capacity (0 = unlimited).
	Capacity *int

	// Logger, if non-nil, replaces the Manager's logger.
	Logger *slog.Logger
}

// Manager is the unified, long-lived owner of CertMagic's in-memory certificate
// cache, background maintenance loop, distributed lock tracking, job queue,
// retry backoff, and TLS / HTTP challenge integration.
//
// Create a Manager with [New], use it across the lifetime of your server
// (updating policies dynamically via [Manager.Reconfigure] on config reloads),
// and call [Manager.Close] on shutdown to stop maintenance and release locks.
type Manager struct {
	optsMu             sync.RWMutex
	storage            Storage
	localCache         Storage
	policy             Policy
	policyForSubject   func(ctx context.Context, subject string) (*Policy, error)
	capacity           int
	renewCheckInterval time.Duration
	ocspCheckInterval  time.Duration
	logger             *slog.Logger

	challenges *ChallengeRegistry

	// In-memory certificate cache keyed by cert.hash, indexed by SAN.
	cacheMu     sync.RWMutex
	cache       map[string]Certificate
	cacheIndex  map[string][]string
	earliest    time.Time
	expiryDirty bool
	expiryMu    sync.Mutex
	renewals    map[certSlot]*managedRenewal

	// Per-Manager coordination (no process globals).
	managedLoadsMu    sync.Mutex
	managedLoads      map[string]*managedLoad
	certLoadWaitersMu sync.Mutex
	certLoadWaiters   map[string]*certLoadWaiter
	obtainWaitersMu   sync.Mutex
	obtainWaiters     map[string]chan struct{}

	jobs             *jobManager
	backoff          *renewalBackoff
	locks            *lockTracker
	rateLimiters     *rateLimiterRegistry
	discoveredEmails *emailCache

	maintenanceEnabled bool
	stopChan           chan struct{}
	doneChan           chan struct{}
	closeOnce          sync.Once
}

type certSlot struct {
	subject string
	specID  string
}

// New constructs a new [Manager] and starts its background maintenance loop
// (unless opts.DisableMaintenance is true). Always call [Manager.Close] when
// done so maintenance stops and any owned storage locks are released.
func New(opts Options) (*Manager, error) {
	if opts.Capacity < 0 {
		return nil, fmt.Errorf("capacity cannot be negative: %d", opts.Capacity)
	}
	if opts.Storage == nil {
		opts.Storage = newDefaultFileStorage()
	}
	if opts.Challenges == nil {
		opts.Challenges = NewChallengeRegistry()
	}
	if opts.RenewCheckInterval <= 0 {
		opts.RenewCheckInterval = DefaultRenewCheckInterval
	}
	if opts.OCSPCheckInterval <= 0 {
		opts.OCSPCheckInterval = DefaultOCSPCheckInterval
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	m := &Manager{
		storage:            opts.Storage,
		localCache:         opts.LocalCache,
		policy:             opts.Policy,
		policyForSubject:   opts.PolicyForSubject,
		capacity:           opts.Capacity,
		renewCheckInterval: opts.RenewCheckInterval,
		ocspCheckInterval:  opts.OCSPCheckInterval,
		logger:             opts.Logger,
		challenges:         opts.Challenges,
		cache:              make(map[string]Certificate),
		cacheIndex:         make(map[string][]string),
		renewals:           make(map[certSlot]*managedRenewal),
		managedLoads:       make(map[string]*managedLoad),
		certLoadWaiters:    make(map[string]*certLoadWaiter),
		obtainWaiters:      make(map[string]chan struct{}),
		jobs:               newJobManager(1000),
		backoff:            newRenewalBackoff(),
		locks:              newLockTracker(),
		rateLimiters:       newRateLimiterRegistry(),
		discoveredEmails:   newEmailCache(),
		maintenanceEnabled: !opts.DisableMaintenance,
		stopChan:           make(chan struct{}),
		doneChan:           make(chan struct{}),
	}

	if m.maintenanceEnabled {
		go m.maintainAssets(0)
	} else {
		close(m.doneChan)
	}

	return m, nil
}

// Reconfigure atomically swaps Manager options (such as PolicyForSubject,
// default Policy, Storage, LocalCache, Capacity, or Logger) without closing
// the Manager or discarding cached certificates. Safe for hot config reloads.
func (m *Manager) Reconfigure(opts ReconfigureOptions) {
	m.optsMu.Lock()
	defer m.optsMu.Unlock()

	if opts.Storage != nil {
		m.storage = opts.Storage
	}
	if opts.ClearLocalCache {
		m.localCache = nil
	} else if opts.LocalCache != nil {
		m.localCache = opts.LocalCache
	}
	if opts.Policy != nil {
		m.policy = *opts.Policy
	}
	if opts.ClearPolicyForSubject {
		m.policyForSubject = nil
	} else if opts.PolicyForSubject != nil {
		m.policyForSubject = opts.PolicyForSubject
	}
	if opts.Capacity != nil && *opts.Capacity >= 0 {
		m.capacity = *opts.Capacity
	}
	if opts.Logger != nil {
		m.logger = opts.Logger
	}
}

// Close stops background maintenance, shuts down internal rate limiters, and
// releases all distributed storage locks acquired by this Manager. It is safe
// to call Close multiple times.
func (m *Manager) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var closeErr error
	m.closeOnce.Do(func() {
		close(m.stopChan)
		select {
		case <-m.doneChan:
		case <-ctx.Done():
			closeErr = ctx.Err()
		}
		m.rateLimiters.stopAll()
		m.locks.releaseAll(ctx, m.loggerOrDefault())
	})
	return closeErr
}

// Challenges returns the [ChallengeRegistry] associated with m.
func (m *Manager) Challenges() *ChallengeRegistry {
	return m.challenges
}

func (m *Manager) loggerOrDefault() *slog.Logger {
	m.optsMu.RLock()
	l := m.logger
	m.optsMu.RUnlock()
	if l == nil {
		return slog.Default()
	}
	return l
}

func (m *Manager) getCapacity() int {
	m.optsMu.RLock()
	capVal := m.capacity
	m.optsMu.RUnlock()
	return capVal
}

func (m *Manager) getRenewCheckInterval() time.Duration {
	m.optsMu.RLock()
	d := m.renewCheckInterval
	m.optsMu.RUnlock()
	return d
}

// policyFor resolves the Policy governing subject. It NEVER acquires cacheMu,
// so callbacks may safely inspect or call back into application state.
func (m *Manager) policyFor(ctx context.Context, subject string) (*Policy, error) {
	m.optsMu.RLock()
	fn := m.policyForSubject
	def := m.policy
	m.optsMu.RUnlock()

	if fn != nil {
		p, err := fn(ctx, subject)
		if err != nil {
			return nil, err
		}
		if p != nil {
			return p, nil
		}
	}
	return &def, nil
}

func (m *Manager) storageFor(p *Policy) Storage {
	if p != nil && p.Storage != nil {
		return p.Storage
	}
	m.optsMu.RLock()
	s := m.storage
	m.optsMu.RUnlock()
	return s
}

func (m *Manager) localCacheFor(p *Policy) Storage {
	if p != nil && p.LocalCache != nil {
		return p.LocalCache
	}
	m.optsMu.RLock()
	lc := m.localCache
	m.optsMu.RUnlock()
	return lc
}

func (m *Manager) cachedStorageFor(p *Policy) Storage {
	return cachedStorage(m.storageFor(p), m.localCacheFor(p), m.loggerOrDefault())
}

func (m *Manager) groundTruthStorageFor(p *Policy) Storage {
	return groundTruthStorage(m.storageFor(p), m.localCacheFor(p), m.loggerOrDefault())
}

func (m *Manager) issuerEnvFor(p *Policy) IssuerEnv {
	disableARI := false
	if p != nil {
		disableARI = p.DisableARI
	}
	return IssuerEnv{
		Storage:      m.storageFor(p),
		Challenges:   m.challenges,
		Logger:       m.loggerOrDefault(),
		DisableARI:   disableARI,
		TLSConfig:    m.TLSConfig,
		locks:        m.locks,
		rateLimiters: m.rateLimiters,
		discovered:   m.discoveredEmails,
	}
}

// specsForPolicy normalizes a Policy into 1..N resolvedCertSpecs.
// For 99% of users, this returns just the primary spec (or primary + auto-MTC
// when Policy.PQC == PQCPreferred).
func (m *Manager) specsForPolicy(ctx context.Context, p *Policy) []resolvedCertSpec {
	if p == nil {
		p = &Policy{}
	}
	primaryIssuers := p.Issuers
	if len(primaryIssuers) == 0 {
		primaryIssuers = []Issuer{&ACMEIssuer{}}
	}
	primary := resolvedCertSpec{
		id:           "",
		keySource:    p.keySourceFor("", nil),
		issuers:      primaryIssuers,
		issuerPolicy: p.IssuerPolicy,
		optional:     false,
	}
	specs := []resolvedCertSpec{primary}

	hasExplicitMTC := false
	for _, extra := range p.AdditionalCerts {
		if extra.ID == "mtc" {
			hasExplicitMTC = true
			break
		}
	}

	if p.PQC == PQCPreferred && !hasExplicitMTC {
		env := m.issuerEnvFor(p)
		var mtcIssuers []Issuer
		mtcKeyType := MLDSA44
		for _, iss := range primaryIssuers {
			if provider, ok := IssuerAs[MTCCompanionProvider](iss); ok {
				if comp, kt, ok := provider.MTCCompanion(ctx, env); ok && comp != nil {
					mtcIssuers = append(mtcIssuers, comp)
					if kt != "" {
						mtcKeyType = kt
					}
				}
			}
		}
		if len(mtcIssuers) > 0 {
			specs = append(specs, resolvedCertSpec{
				id:           "mtc",
				keySource:    StandardKeyGenerator{KeyType: mtcKeyType},
				issuers:      mtcIssuers,
				issuerPolicy: p.IssuerPolicy,
				optional:     true,
			})
		}
	}

	for i, extra := range p.AdditionalCerts {
		id := extra.ID
		if id == "" {
			id = fmt.Sprintf("cert%d", i+1)
		}
		issuers := extra.Issuers
		if len(issuers) == 0 {
			issuers = primaryIssuers
		}
		issPolicy := extra.IssuerPolicy
		if issPolicy == "" {
			issPolicy = p.IssuerPolicy
		}
		specs = append(specs, resolvedCertSpec{
			id:           id,
			keySource:    p.keySourceFor(extra.KeyType, extra.KeySource),
			issuers:      issuers,
			issuerPolicy: issPolicy,
			optional:     extra.Optional,
		})
	}

	return specs
}

func storageIssuerKey(issuer Issuer, specID string) string {
	base := issuer.IssuerKey()
	if specID == "" {
		return base
	}
	safeID := StorageKeys.Safe(specID)
	if safeID == "" || strings.HasSuffix(base, "__"+safeID) {
		return base
	}
	return base + "__" + safeID
}

// Manage obtains, loads, and maintains certificates for subjects according to
// each subject's Policy. By default Manage runs synchronously; pass [WithAsync]
// to run loading and issuance in the background.
func (m *Manager) Manage(ctx context.Context, subjects []string, opts ...ManageOption) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var cfg manageOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	for _, rawSubject := range subjects {
		subject := normalizedName(rawSubject)
		p, err := m.policyFor(ctx, subject)
		if err != nil {
			return fmt.Errorf("%s: resolving policy: %w", subject, err)
		}

		if p.OnDemand != nil {
			p.OnDemand.allowHost(subject)
			continue
		}

		if cfg.async {
			endLoad := m.beginManagedLoad(subject)
			go func(subj string, policy *Policy) {
				defer endLoad()
				if err := m.manageOne(ctx, policy, subj, true); err != nil {
					m.loggerOrDefault().Error("initiating certificate management",
						slog.String("subject", subj),
						slog.Any("error", err))
				}
			}(subject, p)
		} else {
			if err := m.manageOne(ctx, p, subject, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) manageOne(ctx context.Context, p *Policy, subject string, async bool) error {
	specs := m.specsForPolicy(ctx, p)
	var firstErr error
	for _, spec := range specs {
		err := m.manageOneSpec(ctx, p, spec, subject, async)
		if err != nil {
			if spec.optional {
				m.loggerOrDefault().Warn("optional certificate variant management failed",
					slog.String("subject", subject),
					slog.String("spec_id", spec.id),
					slog.Any("error", err))
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			if !async {
				return err
			}
		}
	}
	return firstErr
}

func (m *Manager) manageOneSpec(ctx context.Context, p *Policy, spec resolvedCertSpec, subject string, async bool) error {
	// If this exact slot is already cached & managed, nothing to do.
	for _, cert := range m.getAllMatchingCerts(subject) {
		if cert.managed && cert.specID == spec.id {
			return nil
		}
	}

	cert, err := m.cacheManagedSpec(ctx, p, spec, subject)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errUnusableCert) {
			return fmt.Errorf("%s: caching certificate: %w", subject, err)
		}
		obtain := func() error {
			var obtainErr error
			if async {
				obtainErr = m.obtainSpec(ctx, p, spec, subject, true, false)
			} else {
				obtainErr = m.obtainSpec(ctx, p, spec, subject, false, true)
			}
			if obtainErr != nil {
				return fmt.Errorf("%s: obtaining certificate: %w", subject, obtainErr)
			}
			cert, obtainErr = m.cacheManagedSpec(ctx, p, spec, subject)
			if obtainErr != nil {
				return fmt.Errorf("%s: caching certificate after obtaining it: %w", subject, obtainErr)
			}
			return nil
		}
		if async {
			m.jobs.Submit(m.loggerOrDefault(), "", obtain)
			return nil
		}
		return obtain()
	}

	renew := func() error {
		if !cert.Expired() && cert.ocsp != nil && cert.ocsp.Status == ocsp.Revoked {
			_, err = m.forceRenew(ctx, p, spec, m.loggerOrDefault(), cert)
			return err
		}

		if !p.DisableARI && cert.ari.NeedsRefresh() {
			cert, _, err = m.updateARI(ctx, p, spec, cert, m.loggerOrDefault())
			if err != nil {
				m.loggerOrDefault().Error("updating ARI upon managing", slog.Any("error", err))
			}
		}

		if m.certNeedsRenewal(p, cert.Chain(), cert.ari, true) {
			var renewErr error
			if async {
				renewErr = m.renewStoredCert(ctx, p, spec, subject, false, false, true, false, nil)
			} else {
				renewErr = m.renewStoredCert(ctx, p, spec, subject, false, false, false, true, nil)
			}
			if renewErr != nil {
				return fmt.Errorf("%s: renewing certificate: %w", subject, renewErr)
			}
			if _, err := m.reloadManagedCertificate(ctx, p, spec, cert); err != nil {
				return fmt.Errorf("%s: reloading renewed certificate into memory: %w", subject, err)
			}
		}
		return nil
	}

	if async {
		m.jobs.Submit(m.loggerOrDefault(), renewalJobName(subject, spec.id), renew)
		return nil
	}
	return renew()
}

func renewalJobName(subject, specID string) string {
	if specID == "" {
		return "renew_" + subject
	}
	return "renew_" + subject + "__" + specID
}

// Obtain obtains certificate(s) for subject and saves them to storage without
// loading them into the in-memory cache. It is a no-op if valid matching
// resources already exist in storage.
func (m *Manager) Obtain(ctx context.Context, subject string, opts ...ObtainOption) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var cfg obtainOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	subject = normalizedName(subject)
	p, err := m.policyFor(ctx, subject)
	if err != nil {
		return err
	}
	specs := m.specsForPolicy(ctx, p)
	var matched bool
	for _, spec := range specs {
		if cfg.hasSpecID && spec.id != cfg.specID {
			continue
		}
		matched = true
		if err := m.obtainSpec(ctx, p, spec, subject, cfg.async, cfg.interactive); err != nil {
			if spec.optional && !cfg.hasSpecID {
				m.loggerOrDefault().Warn("optional certificate variant obtain failed",
					slog.String("subject", subject),
					slog.String("spec_id", spec.id),
					slog.Any("error", err))
				continue
			}
			return err
		}
	}
	if cfg.hasSpecID && !matched {
		return fmt.Errorf("unknown certificate spec ID %q", cfg.specID)
	}
	return nil
}

func (m *Manager) obtainSpec(ctx context.Context, p *Policy, spec resolvedCertSpec, name string, retry, interactive bool) error {
	if len(spec.issuers) == 0 {
		return fmt.Errorf("no issuers configured; impossible to obtain or check for existing certificate in storage")
	}

	log := m.loggerOrDefault().With(slog.String("component", "obtain"))
	name = m.transformSubject(ctx, p, log, name)

	if m.storageHasMatchingCertResources(ctx, p, spec, name) {
		return nil
	}

	if err := m.checkStorage(ctx, p); err != nil {
		return fmt.Errorf("failed storage check: %w - storage is probably misconfigured", err)
	}

	storage := m.storageFor(p)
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

	return m.obtainCertWithLock(ctx, p, spec, log, name, lockKey, retry, interactive)
}

func (m *Manager) obtainCertWithLock(ctx context.Context, p *Policy, spec resolvedCertSpec, log *slog.Logger, name, lockKey string, retry, interactive bool) error {
	storage := m.storageFor(p)
	env := m.issuerEnvFor(p)

	f := func(ctx context.Context, attempt int) error {
		if err := m.renewLockLease(ctx, storage, lockKey, attempt); err != nil {
			return fmt.Errorf("unable to renew lock lease %q: %w", lockKey, err)
		}

		if m.storageHasMatchingCertResources(ctx, p, spec, name) {
			log.Info("certificate already exists in storage", slog.String("identifier", name), slog.String("spec_id", spec.id))
			return nil
		}

		log.Info("obtaining certificate", slog.String("identifier", name), slog.String("spec_id", spec.id))

		if err := m.emit(ctx, p, Event{
			Kind:       EventCertObtaining,
			Identifier: name,
			SpecID:     spec.id,
		}); err != nil {
			return fmt.Errorf("obtaining certificate aborted by event handler: %w", err)
		}

		var privKey crypto.Signer
		var privKeyPEM []byte
		var issuers []Issuer
		var err error
		if p.ReusePrivateKeys {
			privKey, privKeyPEM, issuers, err = m.reusePrivateKey(ctx, p, spec, name)
			if err != nil {
				return err
			}
		} else {
			issuers = slices.Clone(spec.issuers)
		}
		if spec.issuerPolicy == UseFirstRandomIssuer {
			weakrand.Shuffle(len(issuers), func(i, j int) {
				issuers[i], issuers[j] = issuers[j], issuers[i]
			})
		}
		if privKey == nil {
			genKey, err := spec.keySource.GenerateKey()
			if err != nil {
				return err
			}
			signer, ok := genKey.(crypto.Signer)
			if !ok {
				return fmt.Errorf("generated key %T does not implement crypto.Signer", genKey)
			}
			privKey = signer
			privKeyPEM, err = PEMEncodePrivateKey(privKey)
			if err != nil {
				return err
			}
		}

		csr, err := GenerateCSR(privKey, []string{name})
		if err != nil {
			return err
		}

		var issuedCert *IssuedCertificate
		var issuerUsed Issuer
		var issuerKeys []string
		for i, issuer := range issuers {
			issKey := storageIssuerKey(issuer, spec.id)
			issuerKeys = append(issuerKeys, issKey)

			log.Debug("trying issuer",
				slog.Int("index", i+1),
				slog.Int("total", len(issuers)),
				slog.String("issuer_key", issKey))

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
				Identifiers: []string{name},
				PrivateKey:  privKey,
				CSR:         csr,
				Attempt:     attempt,
				Interactive: interactive,
				Env:         env,
			}
			issuedCert, err = issuer.Issue(ctx, req)
			if err == nil {
				err = ValidateIssuedCertificate(issuedCert, privKeyPEM, csr)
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
				Renewal:    false,
				Identifier: name,
				SpecID:     spec.id,
				Issuers:    issuerKeys,
				Error:      err,
			})
			return fmt.Errorf("[%s] Obtain: %w", name, err)
		}

		issKey := storageIssuerKey(issuerUsed, spec.id)
		certRes := buildCertificateResource(namesFromCSR(csr), issuedCert, privKeyPEM, issKey, spec.id, log)
		if err := m.saveCertResource(ctx, p, issKey, certRes); err != nil {
			return fmt.Errorf("[%s] Obtain: saving assets: %w", name, err)
		}

		log.Info("certificate obtained successfully",
			slog.String("identifier", name),
			slog.String("issuer_key", issKey),
			slog.String("spec_id", spec.id))

		certKey := certRes.NamesKey()
		_ = m.emit(ctx, p, Event{
			Kind:            EventCertObtained,
			Renewal:         false,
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

	if retry {
		return doWithRetry(ctx, log, f)
	}
	return f(ctx, 0)
}

func buildCertificateResource(sans []string, issued *IssuedCertificate, privKeyPEM []byte, issuerKey, specID string, log *slog.Logger) CertificateResource {
	var metaJSON []byte
	if issued.Metadata != nil {
		var err error
		metaJSON, err = json.Marshal(issued.Metadata)
		if err != nil && log != nil {
			log.Error("unable to encode certificate metadata", slog.Any("error", err))
		}
	}

	var storedAlts []StoredAlternate
	for _, alt := range issued.Alternates {
		id := altChainID(alt)
		storedAlts = append(storedAlts, StoredAlternate{
			ID:                id,
			URL:               alt.URL,
			TrustAnchorID:     slices.Clone(alt.TrustAnchorID),
			TrustAnchorGroups: cloneByteSlices(alt.TrustAnchorGroups),
			Signatureless:     alt.Signatureless,
		})
	}

	var pending []PendingAlternate
	for _, u := range issued.OptionalAlternates {
		if u != "" {
			pending = append(pending, PendingAlternate{URL: u})
		}
	}

	return CertificateResource{
		SANs:              sans,
		CertificatePEM:    issued.Chain.ChainPEM,
		PrivateKeyPEM:     privKeyPEM,
		IssuerData:        metaJSON,
		TrustAnchorID:     slices.Clone(issued.Chain.TrustAnchorID),
		TrustAnchorGroups: cloneByteSlices(issued.Chain.TrustAnchorGroups),
		Signatureless:     issued.Chain.Signatureless,
		Alternates:        storedAlts,
		PendingAlternates: pending,
		SpecID:            specID,
		issuerKey:         issuerKey,
		loadedAlternates:  slices.Clone(issued.Alternates),
	}
}

func altChainID(alt CertificateChain) string {
	if alt.URL != "" {
		return fastHash([]byte(alt.URL))
	}
	return fastHash(alt.ChainPEM)
}

func cloneByteSlices(in [][]byte) [][]byte {
	if len(in) == 0 {
		return nil
	}
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = slices.Clone(b)
	}
	return out
}

func (m *Manager) reusePrivateKey(ctx context.Context, p *Policy, spec resolvedCertSpec, domain string) (crypto.Signer, []byte, []Issuer, error) {
	storage := m.storageFor(p)
	issuers := slices.Clone(spec.issuers)

	for i, issuer := range issuers {
		issKey := storageIssuerKey(issuer, spec.id)
		privKeyPEM, err := storage.Load(ctx, StorageKeys.SitePrivateKey(issKey, domain))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("loading existing private key for reuse with issuer %s: %w", issKey, err)
		}

		privKey, err := PEMDecodePrivateKey(privKeyPEM)
		if err != nil {
			return nil, nil, nil, err
		}
		if !keyMatchesSource(privKey, spec.keySource) {
			m.loggerOrDefault().Info("stored private key does not match configured key source; skipping reuse",
				slog.String("identifier", domain),
				slog.String("issuer_key", issKey))
			continue
		}

		issuers = append([]Issuer{issuer}, append(issuers[:i], issuers[i+1:]...)...)
		return privKey, privKeyPEM, issuers, nil
	}

	return nil, nil, issuers, nil
}

func (m *Manager) storageHasCertResourcesAnyIssuer(ctx context.Context, p *Policy, spec resolvedCertSpec, name string) bool {
	storage := m.storageFor(p)
	for _, iss := range spec.issuers {
		issKey := storageIssuerKey(iss, spec.id)
		if storage.Exists(ctx, StorageKeys.SiteCert(issKey, name)) &&
			storage.Exists(ctx, StorageKeys.SitePrivateKey(issKey, name)) &&
			storage.Exists(ctx, StorageKeys.SiteMeta(issKey, name)) {
			return true
		}
	}
	return false
}

func (m *Manager) storageHasMatchingCertResources(ctx context.Context, p *Policy, spec resolvedCertSpec, name string) bool {
	if !m.storageHasCertResourcesAnyIssuer(ctx, p, spec, name) {
		return false
	}
	certRes, err := m.loadCertResourceAnyIssuer(ctx, p, spec, name, m.groundTruthStorageFor(p))
	if err != nil {
		return !errors.Is(err, errUnusableCert)
	}
	_, err = tls.X509KeyPair(certRes.CertificatePEM, certRes.PrivateKeyPEM)
	return err == nil
}

func (m *Manager) saveCertResource(ctx context.Context, p *Policy, issuerKey string, cert CertificateResource) error {
	metaBytes, err := json.MarshalIndent(cert, "", "\t")
	if err != nil {
		return fmt.Errorf("encoding certificate metadata: %w", err)
	}

	certKey := cert.NamesKey()
	all := []keyValue{
		{key: StorageKeys.SitePrivateKey(issuerKey, certKey), value: cert.PrivateKeyPEM},
		{key: StorageKeys.SiteCert(issuerKey, certKey), value: cert.CertificatePEM},
		{key: StorageKeys.SiteMeta(issuerKey, certKey), value: metaBytes},
	}
	for _, alt := range cert.loadedAlternates {
		if len(alt.ChainPEM) == 0 {
			continue
		}
		all = append(all, keyValue{
			key:   StorageKeys.SiteAlternateCert(issuerKey, certKey, altChainID(alt)),
			value: alt.ChainPEM,
		})
	}

	folder := StorageKeys.CertsSitePrefix(issuerKey, certKey)
	return withStorageFolderLock(ctx, m.locks, m.storageFor(p), m.loggerOrDefault(), folder, func() error {
		return storeTx(ctx, m.groundTruthStorageFor(p), all)
	})
}

func (m *Manager) loadCertResourceAnyIssuer(ctx context.Context, p *Policy, spec resolvedCertSpec, certNamesKey string, storage Storage) (CertificateResource, error) {
	if len(spec.issuers) == 1 {
		return m.loadCertResource(ctx, p, spec.issuers[0], spec.id, certNamesKey, storage)
	}

	type decodedCertResource struct {
		CertificateResource
		issuerKey string
		decoded   *x509.Certificate
	}
	var certResources []decodedCertResource
	var lastErr error

	for _, issuer := range spec.issuers {
		issKey := storageIssuerKey(issuer, spec.id)
		certRes, err := m.loadCertResource(ctx, p, issuer, spec.id, certNamesKey, storage)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				if lastErr == nil {
					lastErr = err
				}
				continue
			}
			if errors.Is(err, errUnusableCert) {
				lastErr = err
				continue
			}
			return CertificateResource{}, err
		}
		certs, err := parseCertsFromPEMBundle(certRes.CertificatePEM)
		if err != nil {
			lastErr = fmt.Errorf("%w: %w", errUnusableCert, err)
			continue
		}
		certResources = append(certResources, decodedCertResource{
			CertificateResource: certRes,
			issuerKey:           issKey,
			decoded:             certs[0],
		})

		if p.LoadFirstUsableCert {
			var ari acme.RenewalInfo
			if !p.DisableARI {
				if ariPtr, err := certRes.getARI(); err == nil && ariPtr != nil {
					ari = *ariPtr
				}
			}
			if !m.certNeedsRenewal(p, certs, ari, false) {
				break
			}
		}
	}
	if len(certResources) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("no certificate resources found")
		}
		return CertificateResource{}, lastErr
	}

	sort.Slice(certResources, func(i, j int) bool {
		return certResources[j].decoded.NotBefore.Before(certResources[i].decoded.NotBefore)
	})

	m.loggerOrDefault().Debug("loading managed certificate",
		slog.String("domain", certNamesKey),
		slog.Time("expiration", expiresAt(certResources[0].decoded)),
		slog.String("issuer_key", certResources[0].issuerKey))

	return certResources[0].CertificateResource, nil
}

func (m *Manager) loadCertResource(ctx context.Context, p *Policy, issuer Issuer, specID, certNamesKey string, storage Storage) (CertificateResource, error) {
	issKey := storageIssuerKey(issuer, specID)
	certRes := CertificateResource{issuerKey: issKey, SpecID: specID}

	normalized, err := idna.ToASCII(certNamesKey)
	if err != nil {
		return CertificateResource{}, fmt.Errorf("converting %q to ASCII: %w", certNamesKey, err)
	}

	keyBytes, err := storage.Load(ctx, StorageKeys.SitePrivateKey(issKey, normalized))
	if err != nil {
		return CertificateResource{}, err
	}
	certRes.PrivateKeyPEM = keyBytes

	certBytes, err := storage.Load(ctx, StorageKeys.SiteCert(issKey, normalized))
	if err != nil {
		return CertificateResource{}, err
	}
	certRes.CertificatePEM = certBytes

	metaBytes, err := storage.Load(ctx, StorageKeys.SiteMeta(issKey, normalized))
	if err != nil {
		return CertificateResource{}, err
	}
	if err := json.Unmarshal(metaBytes, &certRes); err != nil {
		return CertificateResource{}, fmt.Errorf("%w: decoding certificate metadata: %w", errUnusableCert, err)
	}
	certRes.issuerKey = issKey
	if certRes.SpecID == "" {
		certRes.SpecID = specID
	}

	// Best-effort load any additive alternate chains (e.g., landmark-relative MTCs).
	for _, altMeta := range certRes.Alternates {
		altPEM, err := storage.Load(ctx, StorageKeys.SiteAlternateCert(issKey, normalized, altMeta.ID))
		if err != nil {
			continue
		}
		certRes.loadedAlternates = append(certRes.loadedAlternates, CertificateChain{
			ChainPEM:          altPEM,
			URL:               altMeta.URL,
			TrustAnchorID:     slices.Clone(altMeta.TrustAnchorID),
			TrustAnchorGroups: cloneByteSlices(altMeta.TrustAnchorGroups),
			Signatureless:     altMeta.Signatureless,
		})
	}

	if ls, ok := storage.(localCacheStorage); ok && ls.readLocal {
		if _, _, stale := m.managedCertNeedsRenewal(p, certRes, false); stale {
			if current, err := m.loadCertResource(ctx, p, issuer, specID, certNamesKey, m.groundTruthStorageFor(p)); err == nil {
				return current, nil
			}
		}
	}

	return certRes, nil
}

// CacheManagedCertificate loads the primary managed certificate for subject
// from storage into the in-memory cache.
func (m *Manager) CacheManagedCertificate(ctx context.Context, subject string) (Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	subject = normalizedName(subject)
	p, err := m.policyFor(ctx, subject)
	if err != nil {
		return Certificate{}, err
	}
	specs := m.specsForPolicy(ctx, p)
	return m.cacheManagedSpec(ctx, p, specs[0], subject)
}

func (m *Manager) cacheManagedSpec(ctx context.Context, p *Policy, spec resolvedCertSpec, domain string) (Certificate, error) {
	domain = m.transformSubject(ctx, p, nil, domain)
	cert, err := m.loadManagedCertificate(ctx, p, spec, domain, m.cachedStorageFor(p))
	if m.localCacheFor(p) != nil && errors.Is(err, errUnusableCert) {
		m.loggerOrDefault().Warn("certificate assets from local cache are unusable; reloading from storage",
			slog.String("identifier", domain),
			slog.String("spec_id", spec.id),
			slog.Any("error", err))
		cert, err = m.loadManagedCertificate(ctx, p, spec, domain, m.groundTruthStorageFor(p))
	}
	if err != nil {
		return cert, err
	}
	m.cacheCertificate(cert)
	_ = m.emit(ctx, p, Event{
		Kind:        EventCachedManagedCert,
		Identifiers: slices.Clone(cert.Names),
		SpecID:      cert.specID,
		Issuer:      cert.issuerKey,
	})
	return cert, nil
}

// WarmLocalCache copies certificate assets for subject from authoritative
// Storage into LocalCache without loading them into the in-memory cache.
func (m *Manager) WarmLocalCache(ctx context.Context, subject string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	subject = normalizedName(subject)
	p, err := m.policyFor(ctx, subject)
	if err != nil {
		return err
	}
	if m.localCacheFor(p) == nil {
		return fmt.Errorf("no local cache configured; nothing to warm")
	}
	subject = m.transformSubject(ctx, p, nil, subject)
	specs := m.specsForPolicy(ctx, p)
	var firstErr error
	for _, spec := range specs {
		if _, err := m.loadCertResourceAnyIssuer(ctx, p, spec, subject, m.cachedStorageFor(p)); err != nil {
			if spec.optional {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (m *Manager) loadManagedCertificate(ctx context.Context, p *Policy, spec resolvedCertSpec, domain string, storage Storage) (Certificate, error) {
	certRes, err := m.loadCertResourceAnyIssuer(ctx, p, spec, domain, storage)
	if err != nil {
		return Certificate{}, err
	}
	return m.managedCertificateFromResource(ctx, p, domain, spec.id, certRes)
}

func (m *Manager) managedCertificateFromResource(ctx context.Context, p *Policy, domain, specID string, certRes CertificateResource) (Certificate, error) {
	cert, err := m.makeCertificateWithOCSP(ctx, p, certRes.CertificatePEM, certRes.PrivateKeyPEM, certRes.TrustAnchorID, certRes.TrustAnchorGroups, certRes.Signatureless)
	if err != nil {
		return cert, fmt.Errorf("%w: %w", errUnusableCert, err)
	}
	if name, err := idna.ToASCII(normalizedName(domain)); err == nil {
		if i := slices.Index(cert.Names, name); i > 0 {
			copy(cert.Names[1:i+1], cert.Names[:i])
			cert.Names[0] = name
		}
	}
	cert.managed = true
	cert.issuerKey = certRes.issuerKey
	cert.specID = specID
	cert.pendingAlternates = slices.Clone(certRes.PendingAlternates)

	// Load TrustAnchorID/Groups from ACME metadata if not explicitly set on resource.
	if acmeData, err := certRes.getACMEData(); err == nil {
		if len(cert.trustAnchorID) == 0 && len(acmeData.TrustAnchorID) > 0 {
			cert.trustAnchorID = slices.Clone(acmeData.TrustAnchorID)
			cert.isMTC = true
		}
		if len(cert.trustAnchorGroups) == 0 && len(acmeData.TrustAnchorGroups) > 0 {
			cert.trustAnchorGroups = cloneByteSlices(acmeData.TrustAnchorGroups)
			cert.isMTC = true
		}
		if acmeData.RenewalInfo != nil {
			cert.ari = *acmeData.RenewalInfo
		}
	}

	// Build tls.Certificate entries for loaded alternate chains.
	for _, alt := range certRes.loadedAlternates {
		pair, err := tls.X509KeyPair(alt.ChainPEM, certRes.PrivateKeyPEM)
		if err != nil {
			continue
		}
		if pair.Leaf == nil && len(pair.Certificate) > 0 {
			pair.Leaf, _ = x509.ParseCertificate(pair.Certificate[0])
		}
		cert.alternates = append(cert.alternates, altCertificate{
			tlsCert: pair,
			chain:   alt,
		})
	}

	return cert, nil
}

func (m *Manager) makeCertificateWithOCSP(ctx context.Context, p *Policy, certPEM, keyPEM []byte, tai []byte, taiGroups [][]byte, signatureless bool) (Certificate, error) {
	cert, err := makeCertificate(certPEM, keyPEM)
	if err != nil {
		return cert, err
	}
	cert.trustAnchorID = slices.Clone(tai)
	cert.trustAnchorGroups = cloneByteSlices(taiGroups)
	cert.signatureless = signatureless
	if len(tai) > 0 || len(taiGroups) > 0 || signatureless {
		cert.isMTC = true
	}
	if p != nil && !p.OCSP.DisableStapling && !cert.IsMTC() {
		err = stapleOCSP(ctx, p.OCSP, m.cachedStorageFor(p), &cert, certPEM, m.loggerOrDefault())
		if errors.Is(err, ErrNoOCSPServerSpecified) {
			m.loggerOrDefault().Debug("stapling OCSP", slog.Any("error", err), slog.Any("identifiers", cert.Names))
		} else if err != nil {
			m.loggerOrDefault().Warn("stapling OCSP", slog.Any("error", err), slog.Any("identifiers", cert.Names))
		}
	}
	return cert, nil
}

// AddUnmanaged adds an unmanaged tls.Certificate to the in-memory cache and
// returns its hash.
func (m *Manager) AddUnmanaged(ctx context.Context, tlsCert tls.Certificate, opts UnmanagedOptions) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var cert Certificate
	if err := fillCertFromLeaf(&cert, tlsCert); err != nil {
		return "", err
	}
	logger := m.loggerOrDefault()
	if time.Now().After(cert.Leaf.NotAfter) {
		logger.Warn("unmanaged certificate has expired",
			slog.Time("not_after", cert.Leaf.NotAfter),
			slog.Any("subjects", cert.Names))
	} else if time.Until(cert.Leaf.NotAfter) < 24*time.Hour {
		logger.Warn("unmanaged certificate expires within 1 day",
			slog.Time("not_after", cert.Leaf.NotAfter),
			slog.Any("subjects", cert.Names))
	}
	p, _ := m.policyFor(ctx, firstOrEmpty(cert.Names))
	if p != nil && !p.OCSP.DisableStapling && !cert.IsMTC() {
		err := stapleOCSP(ctx, p.OCSP, m.cachedStorageFor(p), &cert, nil, logger)
		if errors.Is(err, ErrNoOCSPServerSpecified) {
			logger.Debug("stapling OCSP", slog.Any("error", err))
		} else if err != nil {
			logger.Warn("stapling OCSP", slog.Any("error", err))
		}
	}
	return m.insertUnmanaged(ctx, p, cert, opts), nil
}

// AddUnmanagedPEM parses PEM-encoded certificate and private key bytes, adds
// the unmanaged certificate to the in-memory cache, and returns its hash.
func (m *Manager) AddUnmanagedPEM(ctx context.Context, certPEM, keyPEM []byte, opts UnmanagedOptions) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	p, _ := m.policyFor(ctx, "")
	cert, err := m.makeCertificateWithOCSP(ctx, p, certPEM, keyPEM, nil, nil, false)
	if err != nil {
		return "", err
	}
	return m.insertUnmanaged(ctx, p, cert, opts), nil
}

// AddUnmanagedFile reads certFile and keyFile from disk and adds the unmanaged
// certificate to the in-memory cache.
func (m *Manager) AddUnmanagedFile(ctx context.Context, certFile, keyFile string, opts UnmanagedOptions) (string, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return "", err
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return "", err
	}
	return m.AddUnmanagedPEM(ctx, certPEM, keyPEM, opts)
}

func (m *Manager) insertUnmanaged(ctx context.Context, p *Policy, cert Certificate, opts UnmanagedOptions) string {
	cert.Tags = slices.Clone(opts.Tags)
	cert.scope = opts.Scope
	if len(opts.SANs) > 0 {
		cert.Names = make([]string, len(opts.SANs))
		for i, san := range opts.SANs {
			cert.Names[i] = normalizedName(san)
		}
	}

	m.cacheMu.Lock()
	if opts.Replace {
		for _, san := range cert.Names {
			for _, existing := range m.unsyncedGetAllMatchingCerts(san) {
				m.removeCertificateLocked(existing)
			}
		}
	}
	m.unsyncedCacheCertificate(cert)
	m.cacheMu.Unlock()

	_ = m.emit(ctx, p, Event{
		Kind:        EventCachedUnmanagedCert,
		Identifiers: slices.Clone(cert.Names),
		Replacement: opts.Replace,
	})
	return cert.hash
}

// SyncUnmanaged atomically replaces all unmanaged certificates previously
// added with the given scope with certs. This lets servers like Caddy reconcile
// manually-loaded certificates across hot reloads without manual hash diffing
// or transient handshake gaps.
func (m *Manager) SyncUnmanaged(ctx context.Context, scope string, certs []tls.Certificate, tags []string) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if scope == "" {
		return nil, fmt.Errorf("SyncUnmanaged requires a non-empty scope")
	}

	p, _ := m.policyFor(ctx, "")
	logger := m.loggerOrDefault()
	prepared := make([]Certificate, 0, len(certs))
	hashes := make([]string, 0, len(certs))

	for _, tlsCert := range certs {
		var cert Certificate
		if err := fillCertFromLeaf(&cert, tlsCert); err != nil {
			return nil, err
		}
		if p != nil && !p.OCSP.DisableStapling && !cert.IsMTC() {
			if err := stapleOCSP(ctx, p.OCSP, m.cachedStorageFor(p), &cert, nil, logger); err != nil && !errors.Is(err, ErrNoOCSPServerSpecified) {
				logger.Warn("stapling OCSP", slog.Any("error", err))
			}
		}
		cert.Tags = slices.Clone(tags)
		cert.scope = scope
		prepared = append(prepared, cert)
		hashes = append(hashes, cert.hash)
	}

	m.cacheMu.Lock()
	for _, existing := range m.cache {
		if !existing.managed && existing.scope == scope {
			m.removeCertificateLocked(existing)
		}
	}
	for _, cert := range prepared {
		m.unsyncedCacheCertificate(cert)
	}
	m.cacheMu.Unlock()

	return hashes, nil
}

// Revoke revokes the managed certificate(s) for domain via the configured
// Revoker issuer(s) and deletes their assets from storage.
func (m *Manager) Revoke(ctx context.Context, domain string, reason int, opts ...ObtainOption) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var cfg obtainOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	domain = normalizedName(domain)
	p, err := m.policyFor(ctx, domain)
	if err != nil {
		return err
	}
	env := m.issuerEnvFor(p)
	storage := m.storageFor(p)

	for _, spec := range m.specsForPolicy(ctx, p) {
		if cfg.hasSpecID && spec.id != cfg.specID {
			continue
		}
		for i, issuer := range spec.issuers {
			issKey := storageIssuerKey(issuer, spec.id)
			rev, ok := IssuerAs[Revoker](issuer)
			if !ok {
				return fmt.Errorf("issuer %d (%s) is not a Revoker", i, issKey)
			}
			certRes, err := m.loadCertResource(ctx, p, issuer, spec.id, domain, m.groundTruthStorageFor(p))
			if err != nil {
				return err
			}
			if !storage.Exists(ctx, StorageKeys.SitePrivateKey(issKey, domain)) {
				return fmt.Errorf("private key not found for %v", certRes.SANs)
			}
			if err := rev.Revoke(ctx, env, certRes, reason); err != nil {
				return fmt.Errorf("issuer %d (%s): %w", i, issKey, err)
			}
			if err := m.deleteSiteAssets(ctx, p, issKey, domain); err != nil {
				return fmt.Errorf("certificate revoked, but unable to clean up assets from issuer %s: %w", issKey, err)
			}
		}
	}
	return nil
}

// RolloverACMEAccountKey rolls over the managed ACME account key for issuer
// using this Manager's storage, lock tracker, and logger.
func (m *Manager) RolloverACMEAccountKey(ctx context.Context, issuer *ACMEIssuer, newKey crypto.Signer) (acme.Account, error) {
	if issuer == nil {
		return acme.Account{}, fmt.Errorf("issuer cannot be nil")
	}
	p, err := m.policyFor(ctx, "")
	if err != nil {
		return acme.Account{}, err
	}
	return issuer.RolloverAccountKey(ctx, m.issuerEnvFor(p), newKey)
}

// TLSConfig returns a recommended modern tls.Config wired to m.GetCertificate
// and advertising the ACME TLS-ALPN-01 protocol.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		GetCertificate: m.GetCertificate,
		NextProtos:     []string{acmez.ACMETLS1Protocol},
	}
}

// HTTPChallengeHandler wraps next so incoming ACME HTTP-01 (or other issuer
// HTTP validation) requests belonging to this Manager or its shared
// ChallengeRegistry are answered automatically, while all other requests
// (including proxied backend challenges) pass through to next.
func (m *Manager) HTTPChallengeHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.HandleHTTPChallenge(w, r) {
			return
		}
		if next != nil {
			next.ServeHTTP(w, r)
		}
	})
}

// HandleHTTPChallenge attempts to answer an incoming HTTP challenge request
// using m's shared ChallengeRegistry first, then any HTTPChallengeHandler
// issuers configured for the request's Host header. Returns true if the
// response was written.
func (m *Manager) HandleHTTPChallenge(w http.ResponseWriter, r *http.Request) bool {
	if m == nil {
		return false
	}
	host := hostOnly(r.Host)

	// Fast path: check in-process shared ChallengeRegistry for ACME HTTP-01.
	if LooksLikeHTTPChallenge(r) {
		if chal, ok := m.challenges.Get(host); ok {
			if solveHTTPChallenge(m.loggerOrDefault(), w, r, chal.Challenge, false) {
				return true
			}
		}
	}

	// Delegate to issuers configured for this host (handles distributed ACME
	// HTTP-01, blind HTTP-01 when distributed is disabled, and ZeroSSL HTTP
	// validation).
	p, err := m.policyFor(r.Context(), normalizedName(host))
	if err != nil || p == nil {
		return false
	}
	env := m.issuerEnvFor(p)
	seen := make(map[string]struct{})
	for _, spec := range m.specsForPolicy(r.Context(), p) {
		for _, iss := range spec.issuers {
			key := iss.IssuerKey()
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			if h, ok := IssuerAs[HTTPChallengeHandler](iss); ok {
				if h.HandleHTTPChallenge(w, r, env) {
					return true
				}
			}
		}
	}
	return false
}

// ClientCredentials ensures managed certificates for identifiers exist and
// returns a static slice of tls.Certificate chains. For long-lived mTLS clients
// that should pick up certificate renewals and key rotations automatically,
// prefer [Manager.GetClientCertificate].
func (m *Manager) ClientCredentials(ctx context.Context, identifiers []string) ([]tls.Certificate, error) {
	if err := m.Manage(ctx, identifiers); err != nil {
		return nil, err
	}
	var chains []tls.Certificate
	for _, id := range identifiers {
		norm := normalizedName(id)
		p, err := m.policyFor(ctx, norm)
		if err != nil {
			return chains, err
		}
		specs := m.specsForPolicy(ctx, p)
		certRes, err := m.loadCertResourceAnyIssuer(ctx, p, specs[0], norm, m.groundTruthStorageFor(p))
		if err != nil {
			return chains, err
		}
		chain, err := tls.X509KeyPair(certRes.CertificatePEM, certRes.PrivateKeyPEM)
		if err != nil {
			return chains, err
		}
		chains = append(chains, chain)
	}
	return chains, nil
}

// GetClientCertificate returns a live tls.Config.GetClientCertificate callback
// backed by m's warm certificate cache for identifiers. When a managed client
// certificate is renewed or rotated (for example, to ECDSA P-384 or ML-DSA),
// subsequent mTLS handshakes immediately serve the new certificate without
// restarting the client.
func (m *Manager) GetClientCertificate(identifiers ...string) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	ids := make([]string, len(identifiers))
	for i, id := range identifiers {
		ids[i] = normalizedName(id)
	}
	return func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		var candidates []Certificate
		for _, id := range ids {
			candidates = append(candidates, m.MatchingCertificates(id)...)
		}
		if len(candidates) == 0 {
			return nil, fmt.Errorf("%w for client identifiers %v", ErrCertNotAvailable, ids)
		}

		// Pick the highest-ranked unexpired certificate supported by the server.
		var best *Certificate
		bestScore := -1
		now := time.Now()
		for i := range candidates {
			c := &candidates[i]
			if c.IsMTC() {
				continue
			}
			if cri != nil && cri.SupportsCertificate(&c.Certificate) != nil {
				continue
			}
			score := keyStrengthScore(c.Leaf.PublicKey)
			if now.After(c.Leaf.NotBefore) && now.Before(expiresAt(c.Leaf)) {
				score += 1000
			}
			if score > bestScore {
				bestScore = score
				best = c
			}
		}
		if best == nil {
			return &candidates[0].Certificate, nil
		}
		return &best.Certificate, nil
	}
}

// TrustAnchorIDs returns all distinct binary Trust Anchor IDs available among
// cached certificates and their loaded alternates matching subject (useful for
// advertising DNS SVCB/HTTPS tls-trust-anchors records).
func (m *Manager) TrustAnchorIDs(subject string) [][]byte {
	matches := m.MatchingCertificates(normalizedName(subject))
	var out [][]byte
	seen := make(map[string]struct{})
	add := func(id []byte) {
		if len(id) == 0 {
			return
		}
		k := string(id)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, slices.Clone(id))
	}
	for _, c := range matches {
		add(c.trustAnchorID)
		for _, alt := range c.alternates {
			add(alt.chain.TrustAnchorID)
		}
	}
	return out
}

// --- In-memory cache methods ---

func (m *Manager) cacheCertificate(cert Certificate) {
	m.cacheMu.Lock()
	m.unsyncedCacheCertificate(cert)
	m.cacheMu.Unlock()
}

func (m *Manager) unsyncedCacheCertificate(cert Certificate) {
	logger := m.loggerOrDefault()
	if existingCert, ok := m.cache[cert.hash]; ok {
		changed := false
		for _, tag := range cert.Tags {
			if !existingCert.HasTag(tag) {
				existingCert.Tags = append(existingCert.Tags, tag)
				changed = true
			}
		}
		if len(cert.alternates) > len(existingCert.alternates) {
			existingCert.alternates = cert.alternates
			existingCert.pendingAlternates = cert.pendingAlternates
			changed = true
		}
		if changed {
			m.cache[cert.hash] = existingCert
		}
		logger.Debug("certificate already cached",
			slog.Any("subjects", cert.Names),
			slog.Time("expiration", expiresAt(cert.Leaf)),
			slog.Bool("managed", cert.managed),
			slog.String("issuer_key", cert.issuerKey),
			slog.String("spec_id", cert.specID),
			slog.String("hash", cert.hash))
		return
	}

	cacheSize := len(m.cache)
	capVal := m.getCapacity()
	if capVal > 0 && cacheSize >= capVal {
		rnd := weakrand.IntN(cacheSize)
		i := 0
		for _, randomCert := range m.cache {
			if i >= rnd && randomCert.managed {
				logger.Debug("cache full; evicting random certificate",
					slog.Any("removing_subjects", randomCert.Names),
					slog.String("removing_hash", randomCert.hash),
					slog.Any("inserting_subjects", cert.Names),
					slog.String("inserting_hash", cert.hash))
				m.removeCertificateLocked(randomCert)
				break
			}
			i++
		}
	}

	m.cache[cert.hash] = cert
	if !m.expiryDirty {
		m.trackExpiration(cert)
	}
	for _, name := range cert.Names {
		m.cacheIndex[name] = append(m.cacheIndex[name], cert.hash)
	}

	logger.Debug("added certificate to cache",
		slog.Any("subjects", cert.Names),
		slog.Time("expiration", expiresAt(cert.Leaf)),
		slog.Bool("managed", cert.managed),
		slog.String("issuer_key", cert.issuerKey),
		slog.String("spec_id", cert.specID),
		slog.String("hash", cert.hash),
		slog.Int("cache_size", len(m.cache)),
		slog.Int("cache_capacity", capVal))
}

func (m *Manager) removeCertificateLocked(cert Certificate) {
	if cert.hash == "" {
		return
	}
	for _, name := range cert.Names {
		keyList := m.cacheIndex[name]
		for i := 0; i < len(keyList); i++ {
			if keyList[i] == cert.hash {
				keyList = append(keyList[:i], keyList[i+1:]...)
				i--
			}
		}
		if len(keyList) == 0 {
			delete(m.cacheIndex, name)
		} else {
			m.cacheIndex[name] = keyList
		}
	}

	if old, ok := m.cache[cert.hash]; ok && old.managed && old.Leaf != nil && expiresAt(old.Leaf).Equal(m.earliest) {
		m.expiryDirty = true
	}
	delete(m.cache, cert.hash)
}

func (m *Manager) replaceCertificate(oldCert, newCert Certificate) {
	m.cacheMu.Lock()
	m.removeCertificateLocked(oldCert)
	m.unsyncedCacheCertificate(newCert)
	m.cacheMu.Unlock()
	m.loggerOrDefault().Info("replaced certificate in cache",
		slog.Any("subjects", newCert.Names),
		slog.String("spec_id", newCert.specID),
		slog.Time("new_expiration", expiresAt(newCert.Leaf)))
}

func (m *Manager) getAllMatchingCerts(subject string) []Certificate {
	m.cacheMu.RLock()
	defer m.cacheMu.RUnlock()
	return m.unsyncedGetAllMatchingCerts(subject)
}

func (m *Manager) unsyncedGetAllMatchingCerts(subject string) []Certificate {
	allCertKeys := m.cacheIndex[subject]
	certs := make([]Certificate, len(allCertKeys))
	for i, k := range allCertKeys {
		certs[i] = m.cache[k]
	}
	return certs
}

func (m *Manager) getAllCerts() []Certificate {
	m.cacheMu.RLock()
	defer m.cacheMu.RUnlock()
	certs := make([]Certificate, 0, len(m.cache))
	for _, cert := range m.cache {
		certs = append(certs, cert)
	}
	return certs
}

// MatchingCertificates returns all cached certificates matching name, including
// exact SAN matches and wildcard matches.
func (m *Manager) MatchingCertificates(name string) []Certificate {
	name = normalizedName(name)
	certs := m.getAllMatchingCerts(name)
	labels := strings.Split(name, ".")
	for i := range labels {
		labels[i] = "*"
		candidate := strings.Join(labels, ".")
		certs = append(certs, m.getAllMatchingCerts(candidate)...)
	}
	return certs
}

// EarliestManagedExpiration returns the earliest expiration among cached
// managed certificates with a parsed leaf, or zero and false if there are none.
func (m *Manager) EarliestManagedExpiration() (time.Time, bool) {
	m.cacheMu.RLock()
	defer m.cacheMu.RUnlock()
	m.expiryMu.Lock()
	defer m.expiryMu.Unlock()

	if m.expiryDirty {
		m.earliest = time.Time{}
		for _, cert := range m.cache {
			m.trackExpiration(cert)
		}
		m.expiryDirty = false
	}
	return m.earliest, !m.earliest.IsZero()
}

func (m *Manager) trackExpiration(cert Certificate) {
	if !cert.managed || cert.Leaf == nil {
		return
	}
	if expires := expiresAt(cert.Leaf); m.earliest.IsZero() || expires.Before(m.earliest) {
		m.earliest = expires
	}
}

// RemoveManaged removes managed certificates matching subjects from the
// in-memory cache, stopping background maintenance for them.
func (m *Manager) RemoveManaged(subjects []SubjectIssuer) {
	deleteQueue := make([]string, 0, len(subjects))
	for _, subj := range subjects {
		for _, cert := range m.getAllMatchingCerts(normalizedName(subj.Subject)) {
			if !cert.managed {
				continue
			}
			if subj.IssuerKey != "" && cert.issuerKey != subj.IssuerKey {
				continue
			}
			if subj.SpecID != "" && cert.specID != subj.SpecID {
				continue
			}
			deleteQueue = append(deleteQueue, cert.hash)
		}
	}
	m.Remove(deleteQueue)
}

// Remove removes cached certificates with the given hashes.
func (m *Manager) Remove(hashes []string) {
	m.cacheMu.Lock()
	for _, h := range hashes {
		if cert, ok := m.cache[h]; ok {
			m.removeCertificateLocked(cert)
		}
	}
	m.cacheMu.Unlock()
}

// --- Internal helpers ---

func (m *Manager) renewLockLease(ctx context.Context, storage Storage, lockKey string, attempt int) error {
	l, ok := storage.(LockLeaseRenewer)
	if !ok {
		return nil
	}
	leaseDuration := maxRetryDuration
	if attempt >= 0 && attempt < len(retryIntervals) {
		leaseDuration = retryIntervals[attempt]
	}
	leaseDuration += defaultPollTimeout
	m.loggerOrDefault().Debug("renewing lock lease",
		slog.String("lock_key", lockKey),
		slog.Int("attempt", attempt))
	err := l.RenewLockLease(ctx, lockKey, leaseDuration)
	if err == nil {
		m.locks.track(storage, lockKey)
	}
	return err
}

func (m *Manager) transformSubject(ctx context.Context, p *Policy, logger *slog.Logger, name string) string {
	if p == nil || p.SubjectTransformer == nil {
		return name
	}
	transformed := p.SubjectTransformer(ctx, name)
	if logger != nil && transformed != name {
		logger.Debug("transformed subject name",
			slog.String("original", name),
			slog.String("transformed", transformed))
	}
	return transformed
}

func (m *Manager) checkStorage(ctx context.Context, p *Policy) error {
	if p != nil && p.DisableStorageCheck {
		return nil
	}
	storage := m.storageFor(p)
	key := fmt.Sprintf("rw_test_%d", weakrand.Int())
	contents := make([]byte, 1024*10)
	for i := 0; i < len(contents); i += 8 {
		v := weakrand.Uint64()
		contents[i] = byte(v)
		contents[i+1] = byte(v >> 8)
		contents[i+2] = byte(v >> 16)
		contents[i+3] = byte(v >> 24)
		contents[i+4] = byte(v >> 32)
		contents[i+5] = byte(v >> 40)
		contents[i+6] = byte(v >> 48)
		contents[i+7] = byte(v >> 56)
	}
	err := storage.Store(ctx, key, contents)
	if err != nil {
		return err
	}
	defer func() {
		if deleteErr := storage.Delete(ctx, key); deleteErr != nil {
			m.loggerOrDefault().Error("deleting test key from storage",
				slog.String("key", key),
				slog.Any("error", deleteErr))
			if err == nil {
				err = deleteErr
			}
		}
	}()
	loaded, err := storage.Load(ctx, key)
	if err != nil {
		return err
	}
	if !bytes.Equal(contents, loaded) {
		return fmt.Errorf("load yielded different value than was stored; expected %d bytes, got %d bytes", len(contents), len(loaded))
	}
	return nil
}

func (m *Manager) deleteSiteAssets(ctx context.Context, p *Policy, issuerKey, domain string) error {
	storage := m.groundTruthStorageFor(p)
	for _, key := range []string{
		StorageKeys.SiteCert(issuerKey, domain),
		StorageKeys.SitePrivateKey(issuerKey, domain),
		StorageKeys.SiteMeta(issuerKey, domain),
		StorageKeys.CertsSitePrefix(issuerKey, domain),
	} {
		if err := storage.Delete(ctx, key); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("deleting %s: %w", key, err)
		}
	}
	return nil
}

func (m *Manager) lockKey(op, domainName string) string {
	return fmt.Sprintf("%s_%s", op, domainName)
}

func (m *Manager) certNeedsRenewal(p *Policy, chain []*x509.Certificate, ari acme.RenewalInfo, emitLogs bool) bool {
	var logger *slog.Logger
	if emitLogs {
		logger = m.loggerOrDefault()
	}
	return certNeedsRenewal(chain, ari, p, m.getRenewCheckInterval(), logger)
}

func certNeedsRenewal(chain []*x509.Certificate, ari acme.RenewalInfo, p *Policy, renewCheckInterval time.Duration, logger *slog.Logger) bool {
	if len(chain) == 0 || chain[0] == nil {
		if logger != nil {
			logger.Error("cannot check if nil leaf cert needs renewal")
		}
		return false
	}
	leaf := chain[0]
	expiration := expiresAt(leaf)
	if p == nil {
		p = &Policy{}
	}
	if renewCheckInterval <= 0 {
		renewCheckInterval = DefaultRenewCheckInterval
	}

	var log *slog.Logger
	if logger != nil {
		log = logger.With(
			slog.Any("subjects", leaf.DNSNames),
			slog.Time("expiration", expiration),
			slog.String("ari_cert_id", ari.UniqueIdentifier),
			slog.Duration("renew_check_interval", renewCheckInterval),
			slog.Time("window_start", ari.SuggestedWindow.Start),
			slog.Time("window_end", ari.SuggestedWindow.End))
	}

	if !p.DisableARI {
		selectedTime := ari.SelectedTime
		if selectedTime.IsZero() && !ari.SuggestedWindow.Start.IsZero() && !ari.SuggestedWindow.End.IsZero() {
			start, end := ari.SuggestedWindow.Start.Unix()+1, ari.SuggestedWindow.End.Unix()
			if end > start {
				selectedTime = time.Unix(weakrand.Int64N(end-start)+start, 0).UTC()
				if log != nil {
					log.Warn("no renewal time had been selected with ARI; chose an ephemeral one for now",
						slog.Time("ephemeral_selected_time", selectedTime))
				}
			}
		}

		if !selectedTime.IsZero() {
			cutoff := selectedTime.Add(-renewCheckInterval)
			if time.Now().After(cutoff) {
				if log != nil {
					log.Info("certificate needs renewal based on ARI window",
						slog.Time("selected_time", selectedTime),
						slog.Time("renewal_cutoff", cutoff))
				}
				return true
			}
			if currentlyInRenewalWindow(leaf.NotBefore, expiration, 1.0/20.0) {
				if log != nil {
					log.Warn("certificate is in emergency renewal window; superseding ARI",
						slog.Duration("remaining", time.Until(expiration)),
						slog.Time("renewal_cutoff", cutoff))
				}
				return true
			}
		}
	}

	if currentlyInRenewalWindow(leaf.NotBefore, expiration, p.renewalWindowRatio()) {
		if log != nil {
			log.Info("certificate is in configured renewal window based on expiration date",
				slog.Duration("remaining", time.Until(expiration)))
		}
		return true
	}

	if currentlyInRenewalWindow(leaf.NotBefore, expiration, 1.0/50.0) ||
		time.Until(expiration) < renewCheckInterval*5 {
		if log != nil {
			log.Warn("certificate is in emergency renewal window; expiration imminent",
				slog.Duration("remaining", time.Until(expiration)))
		}
		return true
	}

	if p.RenewAt != nil {
		if at := p.RenewAt(chain); !at.IsZero() && !time.Now().Before(at) && leaf.NotBefore.Before(at) {
			if log != nil {
				log.Info("certificate due for early renewal", slog.Time("renew_at", at))
			}
			return true
		}
	}
	return false
}

func (m *Manager) managedCertNeedsRenewal(p *Policy, certRes CertificateResource, emitLogs bool) (time.Duration, *x509.Certificate, bool) {
	certChain, err := parseCertsFromPEMBundle(certRes.CertificatePEM)
	if err != nil || len(certChain) == 0 {
		return 0, nil, true
	}
	var ari acme.RenewalInfo
	if p == nil || !p.DisableARI {
		if ariPtr, err := certRes.getARI(); err == nil && ariPtr != nil {
			ari = *ariPtr
		}
	}
	remaining := time.Until(expiresAt(certChain[0]))
	return remaining, certChain[0], m.certNeedsRenewal(p, certChain, ari, emitLogs)
}

func (m *Manager) managedCertInStorageNeedsRenewal(ctx context.Context, p *Policy, spec resolvedCertSpec, cert Certificate) (bool, error) {
	certRes, err := m.loadCertResourceAnyIssuer(ctx, p, spec, cert.Names[0], m.groundTruthStorageFor(p))
	if err != nil {
		return false, err
	}
	_, _, needsRenew := m.managedCertNeedsRenewal(p, certRes, false)
	return needsRenew, nil
}

func (m *Manager) reloadManagedCertificate(ctx context.Context, p *Policy, spec resolvedCertSpec, oldCert Certificate) (Certificate, error) {
	m.loggerOrDefault().Info("reloading managed certificate",
		slog.Any("identifiers", oldCert.Names),
		slog.String("spec_id", spec.id))
	newCert, err := m.loadManagedCertificate(ctx, p, spec, oldCert.Names[0], m.groundTruthStorageFor(p))
	if err != nil {
		return Certificate{}, fmt.Errorf("loading managed certificate for %v from storage: %w", oldCert.Names, err)
	}
	m.replaceCertificate(oldCert, newCert)
	return newCert, nil
}

func (m *Manager) emit(ctx context.Context, p *Policy, evt Event) error {
	if p == nil || p.OnEvent == nil {
		return nil
	}
	if p.ShouldEmit != nil && !p.ShouldEmit(evt.Kind) {
		return nil
	}
	return p.OnEvent(ctx, evt)
}

func (m *Manager) shouldEmit(p *Policy, kind EventKind) bool {
	if p == nil || p.OnEvent == nil {
		return false
	}
	if p.ShouldEmit == nil {
		return true
	}
	return p.ShouldEmit(kind)
}

func firstOrEmpty(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

const certIssueLockOp = "issue_cert"

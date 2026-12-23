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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/certmagic/internal/ratelimit"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

const (
	defaultHTTPTimeout     = 30 * time.Second
	defaultPollTimeout     = 5 * time.Minute
	defaultRateLimitEvents = 10
	defaultRateLimitWindow = 10 * time.Second
)

type acmeClient struct {
	iss        *ACMEIssuer
	acmeClient *acmez.Client
	account    acme.Account
}

func (am *ACMEIssuer) getHTTPClient() *http.Client {
	if am.HTTPClient != nil {
		return am.HTTPClient
	}
	am.httpOnce.Do(func() {
		proxy := am.HTTPProxy
		if proxy == nil {
			proxy = http.ProxyFromEnvironment
		}
		dialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 2 * time.Minute,
		}
		if am.Resolver != "" {
			resolverAddr := am.Resolver
			dialer.Resolver = &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, resolverAddr)
				},
			}
		}
		transport := &http.Transport{
			Proxy:                 proxy,
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
			ExpectContinueTimeout: 2 * time.Second,
			ForceAttemptHTTP2:     true,
		}
		if am.TrustedRoots != nil {
			transport.TLSClientConfig = &tls.Config{
				RootCAs: am.TrustedRoots,
			}
		}
		am.cachedHTTPClient = &http.Client{
			Transport: transport,
			Timeout:   defaultHTTPTimeout,
		}
	})
	return am.cachedHTTPClient
}

func (am *ACMEIssuer) newACMEClientWithAccount(ctx context.Context, env IssuerEnv, useTestCA, interactive bool) (*acmeClient, error) {
	logger := am.loggerFor(env)

	basicClient, err := am.newBasicACMEClient(env)
	if err != nil {
		return nil, err
	}
	if useTestCA {
		if testCA := am.effectiveTestCA(); testCA != "" {
			basicClient.Client.Directory = testCA
		}
	}

	account, err := am.getAccountToUse(ctx, env, basicClient.Directory)
	if err != nil {
		return nil, err
	}

	if account.Status == "" {
		logger.Info("ACME account has empty status; registering account with ACME server",
			slog.Any("contact", account.Contact),
			slog.String("location", account.Location))

		signer := am.Account.Key
		acctLockKey := accountRegLockKey(account)
		if signer != nil {
			id, err := signerAccountID(basicClient.Directory, signer)
			if err != nil {
				return nil, err
			}
			acctLockKey = "register_acme_signer_" + id
		}

		if env.Storage != nil {
			if err := env.AcquireLock(ctx, env.Storage, acctLockKey); err != nil {
				return nil, fmt.Errorf("locking account registration: %w", err)
			}
			defer func() {
				if err := env.ReleaseLock(ctx, env.Storage, acctLockKey); err != nil {
					logger.Error("failed to unlock account registration lock", slog.Any("error", err))
				}
			}()
		}

		account, err = am.getAccountToUse(ctx, env, basicClient.Directory)
		if err != nil {
			return nil, err
		}

		if account.Status == "" && signer != nil {
			existing, lookupErr := am.lookupSignerAccount(ctx, env, basicClient.Client, signer)
			if lookupErr == nil {
				account = existing
			} else {
				var problem acme.Problem
				if !errors.As(lookupErr, &problem) || problem.Type != acme.ProblemTypeAccountDoesNotExist {
					return nil, lookupErr
				}
			}
		}

		if account.Status == "" {
			if am.Account.OnNew != nil {
				am.mu.Lock()
				account, err = am.Account.OnNew(ctx, am, account)
				am.mu.Unlock()
				if err != nil {
					return nil, fmt.Errorf("account pre-registration callback: %w", err)
				}
				if signer != nil {
					account.PrivateKey = signer
				}
			}

			if interactive {
				if !am.isAgreed() {
					var termsURL string
					dir, err := basicClient.GetDirectory(ctx)
					if err != nil {
						return nil, fmt.Errorf("getting directory: %w", err)
					}
					if dir.Meta != nil {
						termsURL = dir.Meta.TermsOfService
					}
					if termsURL != "" {
						agreed := am.askUserAgreement(termsURL)
						if !agreed {
							return nil, fmt.Errorf("user must agree to CA terms")
						}
						am.mu.Lock()
						am.agreed = true
						am.mu.Unlock()
					}
				}
			} else {
				am.mu.Lock()
				am.agreed = true
				am.mu.Unlock()
			}
			account.TermsOfServiceAgreed = am.isAgreed()

			if am.Account.ExternalAccount != nil {
				if err := account.SetExternalAccountBinding(ctx, basicClient.Client, *am.Account.ExternalAccount); err != nil {
					return nil, err
				}
			}

			account, err = basicClient.NewAccount(ctx, account)
			if err != nil {
				return nil, fmt.Errorf("registering account %v with server: %w", account.Contact, err)
			}
			logger.Info("new ACME account registered",
				slog.Any("contact", account.Contact),
				slog.String("status", account.Status))

			if env.Storage != nil {
				if signer != nil {
					err = am.saveSignerAccount(ctx, env, basicClient.Directory, account)
				} else {
					err = am.saveAccount(ctx, env, basicClient.Directory, account)
				}
				if err != nil {
					return nil, fmt.Errorf("could not save account %v: %w", account.Contact, err)
				}
			}
		} else {
			logger.Info("account has already been registered; reloaded",
				slog.Any("contact", account.Contact),
				slog.String("status", account.Status),
				slog.String("location", account.Location))
		}
	}

	client, err := am.newACMEClient(env, useTestCA, account)
	if err != nil {
		return nil, err
	}

	return &acmeClient{
		iss:        am,
		acmeClient: client,
		account:    account,
	}, nil
}

func (am *ACMEIssuer) newACMEClient(env IssuerEnv, useTestCA bool, account acme.Account) (*acmez.Client, error) {
	client, err := am.newBasicACMEClient(env)
	if err != nil {
		return nil, err
	}
	if useTestCA {
		if testCA := am.effectiveTestCA(); testCA != "" {
			client.Client.Directory = testCA
		}
	}
	if am.PollTimeout > 0 {
		client.Client.PollTimeout = am.PollTimeout
	}

	registry := env.Challenges
	if registry == nil {
		registry = NewChallengeRegistry()
	}
	logger := am.loggerFor(env)

	client.ChallengeSolvers = make(map[string]acmez.Solver)

	if len(am.Challenges.Solvers) > 0 {
		for typ, solver := range am.Challenges.Solvers {
			if solver != nil {
				client.ChallengeSolvers[typ] = solver
			}
		}
	} else {
		if !am.Challenges.DisableHTTP {
			client.ChallengeSolvers[acme.ChallengeTypeHTTP01] = &httpSolver{
				registry: registry,
				handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					am.HandleHTTPChallenge(w, r, env)
				}),
				address: net.JoinHostPort(am.Challenges.ListenHost, strconv.Itoa(am.getHTTPPort())),
				logger:  logger,
			}
		}
		if !am.Challenges.DisableTLSALPN {
			client.ChallengeSolvers[acme.ChallengeTypeTLSALPN01] = &tlsALPNSolver{
				registry:  registry,
				tlsConfig: env.TLSConfig,
				address:   net.JoinHostPort(am.Challenges.ListenHost, strconv.Itoa(am.getTLSALPNPort())),
				keySource: am.Challenges.TLSALPNKeySource,
				logger:    logger,
			}
		}
		if !am.Challenges.DisableDistributed && env.Storage != nil {
			prefix := storageKeyACMECAPrefix(am.IssuerKey())
			for typ, solver := range client.ChallengeSolvers {
				client.ChallengeSolvers[typ] = distributedSolver{
					storage:                env.Storage,
					storageKeyIssuerPrefix: prefix,
					solver:                 solver,
				}
			}
		}
	}

	for name, solver := range client.ChallengeSolvers {
		var ks KeyGenerator
		if name == acme.ChallengeTypeTLSALPN01 {
			ks = am.Challenges.TLSALPNKeySource
		}
		client.ChallengeSolvers[name] = solverWrapper{
			solver:    solver,
			registry:  registry,
			account:   account,
			keySource: ks,
		}
	}

	return client, nil
}

// GetDirectory returns the ACME directory of the primary CA without creating an account.
func (am *ACMEIssuer) GetDirectory(ctx context.Context, env IssuerEnv) (acme.Directory, error) {
	client, err := am.newBasicACMEClient(env)
	if err != nil {
		return acme.Directory{}, err
	}
	return client.GetDirectory(ctx)
}

func (am *ACMEIssuer) newBasicACMEClient(env IssuerEnv) (*acmez.Client, error) {
	caURL := am.effectiveCA()
	if !strings.Contains(caURL, "://") {
		caURL = "https://" + caURL
	}
	u, err := url.Parse(caURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && !SubjectIsInternal(u.Host) {
		return nil, fmt.Errorf("%s: insecure CA URL (HTTPS required for non-internal CA)", caURL)
	}
	return &acmez.Client{
		Client: &acme.Client{
			Directory:  caURL,
			UserAgent:  am.buildUserAgent(),
			HTTPClient: am.getHTTPClient(),
			Logger:     am.loggerFor(env).With(slog.String("component", "acme_client")),
		},
	}, nil
}

func (am *ACMEIssuer) buildUserAgent() string {
	if am.UserAgent != "" {
		return am.UserAgent + " CertMagic"
	}
	return "CertMagic"
}

func (am *ACMEIssuer) getHTTPPort() int {
	if am.Challenges.HTTPPort > 0 {
		return am.Challenges.HTTPPort
	}
	return HTTPChallengePort
}

func (am *ACMEIssuer) getTLSALPNPort() int {
	if am.Challenges.TLSALPNPort > 0 {
		return am.Challenges.TLSALPNPort
	}
	return TLSALPNChallengePort
}

func (client *acmeClient) throttle(ctx context.Context, env IssuerEnv, names []string) error {
	if env.rateLimiters == nil {
		return nil
	}
	events := defaultRateLimitEvents
	window := defaultRateLimitWindow
	if client.iss.RateLimit != nil {
		events = client.iss.RateLimit.Events
		window = client.iss.RateLimit.Window
	}
	if events == 0 && window == 0 {
		return nil
	}
	email := client.iss.getEmail()
	key := client.acmeClient.Directory + "," + email
	rl := env.rateLimiters.getOrCreate(key, events, window)

	logger := client.iss.loggerFor(env)
	logger.Info("waiting on internal rate limiter",
		slog.Any("identifiers", names),
		slog.String("ca", client.acmeClient.Directory),
		slog.String("account", email))
	if err := rl.Wait(ctx); err != nil {
		return err
	}
	logger.Info("done waiting on internal rate limiter",
		slog.Any("identifiers", names),
		slog.String("ca", client.acmeClient.Directory),
		slog.String("account", email))
	return nil
}

func (client *acmeClient) usingTestCA() bool {
	testCA := client.iss.effectiveTestCA()
	return testCA != "" && client.acmeClient.Directory == testCA
}

func (client *acmeClient) revoke(ctx context.Context, cert *x509.Certificate, reason int) error {
	return client.acmeClient.RevokeCertificate(ctx, client.account, cert, client.account.PrivateKey, reason)
}

// rateLimiterRegistry scopes internal ACME rate limiters to a single Manager
// so Manager.Close stops every rate limiter goroutine cleanly.
type rateLimiterRegistry struct {
	mu       sync.Mutex
	limiters map[string]*ratelimit.RingBuffer
	stopped  bool
}

func newRateLimiterRegistry() *rateLimiterRegistry {
	return &rateLimiterRegistry{
		limiters: make(map[string]*ratelimit.RingBuffer),
	}
}

func (r *rateLimiterRegistry) getOrCreate(key string, maxEvents int, window time.Duration) *ratelimit.RingBuffer {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rl, ok := r.limiters[key]; ok {
		return rl
	}
	rl := ratelimit.New(maxEvents, window)
	if r.stopped {
		rl.Stop()
		return rl
	}
	r.limiters[key] = rl
	return rl
}

func (r *rateLimiterRegistry) stopAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = true
	for k, rl := range r.limiters {
		rl.Stop()
		delete(r.limiters, k)
	}
}

// emailCache scopes discovered ACME account emails to a single Manager.
type emailCache struct {
	mu    sync.Mutex
	email string
}

func newEmailCache() *emailCache { return &emailCache{} }

func (ec *emailCache) get() string {
	if ec == nil {
		return ""
	}
	ec.mu.Lock()
	defer ec.mu.Unlock()
	return ec.email
}

func (ec *emailCache) setIfEmpty(email string) {
	if ec == nil || email == "" {
		return
	}
	ec.mu.Lock()
	if ec.email == "" {
		ec.email = email
	}
	ec.mu.Unlock()
}

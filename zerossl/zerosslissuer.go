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

// Package zerossl provides a [certmagic.Issuer] backed by ZeroSSL's REST API
// (distinct from ZeroSSL's ACME endpoint, which uses [certmagic.ACMEIssuer]).
package zerossl

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/caddyserver/certmagic/dns"
	zssl "github.com/caddyserver/zerossl"
	"github.com/mholt/acmez/v3/acme"
	"golang.org/x/net/idna"
)

// ZeroSSLIssuer obtains certificates from ZeroSSL's REST API.
// It implements [certmagic.Issuer], [certmagic.Revoker], and
// [certmagic.HTTPChallengeHandler].
type ZeroSSLIssuer struct {
	// APIKey is the ZeroSSL API access key (REQUIRED).
	APIKey string

	// Storage optionally overrides the Manager's Storage for distributed HTTP
	// validation tokens.
	Storage certmagic.Storage

	// ValidityDays specifies certificate validity duration in days.
	ValidityDays int

	// ListenHost is the host to bind if starting a standalone HTTP validation server.
	ListenHost string

	// AltHTTPPort overrides port 80 for the standalone HTTP validation server.
	AltHTTPPort int

	// CNAMEValidation enables CNAME-based DNS validation instead of HTTP validation.
	CNAMEValidation *dns.DNSManager

	// PollInterval controls how often pending certificate status is polled.
	PollInterval time.Duration

	// Logger optionally overrides the Manager's logger.
	Logger *slog.Logger
}

// IssuerKey returns the unique issuer key for ZeroSSL's REST API.
func (iss *ZeroSSLIssuer) IssuerKey() string { return zerosslIssuerKey }

// Issue obtains a certificate using ZeroSSL's REST API, building ZeroSSL's
// required CommonName-first CSR directly from req.Identifiers and req.PrivateKey.
func (iss *ZeroSSLIssuer) Issue(ctx context.Context, req certmagic.IssueRequest) (*certmagic.IssuedCertificate, error) {
	if len(req.Identifiers) == 0 {
		return nil, fmt.Errorf("no identifiers in IssueRequest")
	}
	if req.PrivateKey == nil {
		return nil, fmt.Errorf("missing PrivateKey in IssueRequest")
	}

	csr, err := buildZeroSSLCSR(req.Identifiers, req.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("building ZeroSSL CSR: %w", err)
	}

	client := iss.getClient()
	logger := iss.loggerFor(req.Env).With(slog.Any("identifiers", req.Identifiers))
	storage := iss.storageFor(req.Env)

	logger.Info("creating certificate")
	cert, err := client.CreateCertificate(ctx, csr, iss.ValidityDays)
	if err != nil {
		return nil, fmt.Errorf("creating certificate: %w", err)
	}

	logger = logger.With(slog.String("cert_id", cert.ID))
	logger.Info("created certificate")

	var retErr error
	defer func(certID string) {
		if retErr != nil {
			if cancelErr := client.CancelCertificate(context.WithoutCancel(ctx), certID); cancelErr == nil {
				logger.Info("canceled certificate")
			} else {
				logger.Error("unable to cancel certificate", slog.Any("error", cancelErr))
			}
		}
	}(cert.ID)

	var verificationMethod zssl.VerificationMethod
	if iss.CNAMEValidation == nil {
		verificationMethod = zssl.HTTPVerification
		logger = logger.With(slog.String("verification_method", string(verificationMethod)))

		valInfo := cert.Validation.OtherMethods[req.Identifiers[0]]
		fakeChallenge := acme.Challenge{
			Identifier: acme.Identifier{Value: req.Identifiers[0]},
			URL:        valInfo.FileValidationURLHTTP,
			Token:      strings.Join(valInfo.FileValidationContent, "\n"),
		}

		if storage != nil {
			if retErr = certmagic.StoreChallengeToken(ctx, storage, iss.challengeStoragePrefix(), req.Identifiers[0], fakeChallenge); retErr != nil {
				return nil, fmt.Errorf("storing validation token: %w", retErr)
			}
			defer func() {
				_ = certmagic.DeleteChallengeToken(context.WithoutCancel(ctx), storage, iss.challengeStoragePrefix(), req.Identifiers[0])
			}()
		}
		if req.Env.Challenges != nil {
			req.Env.Challenges.Set(req.Identifiers[0], certmagic.Challenge{Challenge: fakeChallenge})
			defer req.Env.Challenges.Delete(req.Identifiers[0])
		}

		addr := net.JoinHostPort(iss.ListenHost, strconv.Itoa(iss.getHTTPPort()))
		stopServer, startErr := certmagic.StartChallengeHTTPServer(ctx, req.Env.Challenges, addr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			iss.HandleHTTPChallenge(w, r, req.Env)
		}), logger)
		if startErr != nil {
			retErr = startErr
			return nil, fmt.Errorf("starting HTTP validation server: %w", startErr)
		}
		defer func() { _ = stopServer() }()
	} else {
		verificationMethod = zssl.CNAMEVerification
		logger = logger.With(slog.String("verification_method", string(verificationMethod)))

		records := make(map[string]dns.ZoneRecord, len(cert.Validation.OtherMethods))
		for name, verifyInfo := range cert.Validation.OtherMethods {
			zr, createErr := iss.CNAMEValidation.CreateRecord(ctx, verifyInfo.CnameValidationP1, "CNAME", verifyInfo.CnameValidationP2+".")
			if createErr != nil {
				retErr = createErr
				return nil, fmt.Errorf("creating CNAME record: %w", createErr)
			}
			defer func(name string, zr dns.ZoneRecord) {
				if cleanErr := iss.CNAMEValidation.CleanUpRecord(ctx, zr); cleanErr != nil {
					logger.Warn("cleaning up temporary validation record failed",
						slog.String("dns_name", name),
						slog.Any("error", cleanErr))
				}
			}(name, zr)
			records[name] = zr
		}

		for name, zr := range records {
			if waitErr := iss.CNAMEValidation.Wait(ctx, zr); waitErr != nil {
				logger.Warn("failed CNAME record propagation check", slog.String("domain", name), slog.Any("error", waitErr))
			}
		}
	}

	logger.Info("validating identifiers")
	cert, err = client.VerifyIdentifiers(ctx, cert.ID, verificationMethod, nil)
	if err != nil {
		retErr = err
		return nil, fmt.Errorf("verifying identifiers: %w", err)
	}

	switch cert.Status {
	case "pending_validation":
		logger.Info("validations initiated; waiting for certificate to be issued")
		cert, err = iss.waitForCertToBeIssued(ctx, client, cert)
		if err != nil {
			retErr = err
			return nil, fmt.Errorf("waiting for certificate to be issued: %w", err)
		}
	case "issued":
		logger.Info("validations succeeded; downloading certificate bundle")
	default:
		retErr = fmt.Errorf("unexpected certificate status: %s", cert.Status)
		return nil, retErr
	}

	bundle, err := client.DownloadCertificate(ctx, cert.ID, false)
	if err != nil {
		retErr = err
		return nil, fmt.Errorf("downloading certificate: %w", err)
	}

	logger.Info("successfully downloaded issued certificate")
	return &certmagic.IssuedCertificate{
		Chain: certmagic.CertificateChain{
			ChainPEM: []byte(bundle.CertificateCrt + bundle.CABundleCrt),
		},
		Metadata: cert,
	}, nil
}

// buildZeroSSLCSR places the first identifier (<= 64 chars) in Subject.CommonName
// and any remaining identifiers in SANs, satisfying ZeroSSL's REST API quirk
// without polluting core certmagic.
func buildZeroSSLCSR(identifiers []string, key crypto.Signer) (*x509.CertificateRequest, error) {
	if len(identifiers) == 0 {
		return nil, fmt.Errorf("no identifiers")
	}
	firstASCII, err := idna.ToASCII(identifiers[0])
	if err != nil {
		return nil, err
	}
	var rest []string
	var cn string
	if len(firstASCII) <= 64 {
		cn = firstASCII
		rest = identifiers[1:]
	} else {
		rest = identifiers
	}
	tmpl, err := certmagic.BuildCSRTemplate(rest)
	if err != nil {
		return nil, err
	}
	tmpl.Subject.CommonName = cn
	return certmagic.SignCSR(tmpl, key)
}

func (iss *ZeroSSLIssuer) waitForCertToBeIssued(ctx context.Context, client zssl.Client, cert zssl.CertificateObject) (zssl.CertificateObject, error) {
	ticker := time.NewTicker(iss.pollInterval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return cert, ctx.Err()
		case <-ticker.C:
			var err error
			cert, err = client.GetCertificate(ctx, cert.ID)
			if err != nil {
				return cert, err
			}
			if cert.Status == "issued" {
				return cert, nil
			}
			if cert.Status != "pending_validation" {
				return cert, fmt.Errorf("unexpected certificate status: %s", cert.Status)
			}
		}
	}
}

// Revoke implements [certmagic.Revoker].
func (iss *ZeroSSLIssuer) Revoke(ctx context.Context, _ certmagic.IssuerEnv, cert certmagic.CertificateResource, reason int) error {
	var r zssl.RevocationReason
	switch reason {
	case acme.ReasonKeyCompromise:
		r = zssl.KeyCompromise
	case acme.ReasonAffiliationChanged:
		r = zssl.AffiliationChanged
	case acme.ReasonSuperseded:
		r = zssl.Superseded
	case acme.ReasonCessationOfOperation:
		r = zssl.CessationOfOperation
	case acme.ReasonUnspecified:
		r = zssl.UnspecifiedReason
	default:
		return fmt.Errorf("unsupported reason: %d", reason)
	}
	var certObj zssl.CertificateObject
	if err := json.Unmarshal(cert.IssuerData, &certObj); err != nil {
		return err
	}
	return iss.getClient().RevokeCertificate(ctx, certObj.ID, r)
}

// LooksLikeHTTPValidation reports whether r appears to be a ZeroSSL/Sectigo
// HTTP domain validation request (/.well-known/pki-validation/...).
func LooksLikeHTTPValidation(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.HasPrefix(r.URL.Path, zerosslHTTPValidationBasePath)
}

// HandleHTTPChallenge implements [certmagic.HTTPChallengeHandler] for ZeroSSL's
// HTTP validation path (/.well-known/pki-validation/...).
func (iss *ZeroSSLIssuer) HandleHTTPChallenge(w http.ResponseWriter, r *http.Request, env certmagic.IssuerEnv) bool {
	if iss == nil || !LooksLikeHTTPValidation(r) {
		return false
	}
	logger := iss.loggerFor(env)
	host := hostOnly(r.Host)

	if env.Challenges != nil {
		if chal, ok := env.Challenges.Get(host); ok && chal.URL != "" {
			return answerHTTPValidation(logger, w, r, chal.Challenge, false)
		}
	}

	storage := iss.storageFor(env)
	if storage == nil {
		return false
	}
	valInfo, err := certmagic.LoadChallengeToken(r.Context(), storage, iss.challengeStoragePrefix(), host)
	if err != nil {
		logger.Debug("looking up ZeroSSL HTTP validation info",
			slog.String("host", host),
			slog.String("remote", r.RemoteAddr),
			slog.Any("error", err))
		return false
	}
	return answerHTTPValidation(logger, w, r, valInfo, true)
}

func answerHTTPValidation(logger *slog.Logger, rw http.ResponseWriter, req *http.Request, valInfo acme.Challenge, distributed bool) bool {
	validationURL, err := url.Parse(valInfo.URL)
	if err != nil {
		logger.Error("invalid ZeroSSL validation URL", slog.String("url", valInfo.URL), slog.Any("error", err))
		rw.WriteHeader(http.StatusInternalServerError)
		return true
	}
	if req.URL.Path != validationURL.Path {
		return false
	}

	rw.Header().Add("Content-Type", "text/plain")
	req.Close = true
	_, _ = rw.Write([]byte(valInfo.Token))

	logger.Info("served ZeroSSL HTTP validation credential",
		slog.String("validation_path", valInfo.URL),
		slog.String("remote", req.RemoteAddr),
		slog.Bool("distributed", distributed))
	return true
}

func (iss *ZeroSSLIssuer) challengeStoragePrefix() string {
	return certmagic.StorageKeys.Safe(iss.IssuerKey())
}

func (iss *ZeroSSLIssuer) storageFor(env certmagic.IssuerEnv) certmagic.Storage {
	if iss.Storage != nil {
		return iss.Storage
	}
	return env.Storage
}

func (iss *ZeroSSLIssuer) loggerFor(env certmagic.IssuerEnv) *slog.Logger {
	if iss.Logger != nil {
		return iss.Logger
	}
	return env.LoggerOrDefault()
}

func (iss *ZeroSSLIssuer) pollInterval() time.Duration {
	if iss.PollInterval == 0 {
		return defaultPollInterval
	}
	return iss.PollInterval
}

func (iss *ZeroSSLIssuer) getClient() zssl.Client {
	return zssl.Client{AccessKey: iss.APIKey}
}

func (iss *ZeroSSLIssuer) getHTTPPort() int {
	if iss.AltHTTPPort > 0 {
		return iss.AltHTTPPort
	}
	return certmagic.HTTPChallengePort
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

const (
	zerosslIssuerKey              = "zerossl"
	defaultPollInterval           = 5 * time.Second
	zerosslHTTPValidationBasePath = "/.well-known/pki-validation/"
)

var (
	_ certmagic.Issuer               = (*ZeroSSLIssuer)(nil)
	_ certmagic.Revoker              = (*ZeroSSLIssuer)(nil)
	_ certmagic.HTTPChallengeHandler = (*ZeroSSLIssuer)(nil)
)

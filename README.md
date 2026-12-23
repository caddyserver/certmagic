<p align="center">
	<a href="https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc">
		<picture>
			<source media="(prefers-color-scheme: dark)" srcset="docs/banner/certmagic-banner-dark.png">
			<img src="docs/banner/certmagic-banner.png" alt="CertMagic" width="550">
		</picture>
	</a>
</p>
<h3 align="center">Easy and Powerful TLS Automation</h3>
<p align="center">The same library used by the <a href="https://caddyserver.com">Caddy Web Server</a></p>
<p align="center">
	<a href="https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc"><img src="https://img.shields.io/badge/godoc-reference-blue.svg"></a>
	<a href="https://github.com/caddyserver/certmagic/actions?query=workflow%3ATests"><img src="https://github.com/caddyserver/certmagic/workflows/Tests/badge.svg"></a>
	<a href="https://sourcegraph.com/github.com/caddyserver/certmagic?badge"><img src="https://sourcegraph.com/github.com/caddyserver/certmagic/-/badge.svg"></a>
</p>


Caddy's [automagic TLS features](https://caddyserver.com/docs/automatic-https)&mdash;now for your own Go programs&mdash;in one powerful and easy-to-use library!

CertMagic is the most mature, robust, and powerful ACME client integration for Go... and perhaps ever.

With CertMagic, you can add one line to your Go application to serve securely over TLS, without ever having to touch certificates.

Instead of:

```go
// plaintext HTTP, gross 🤢
http.ListenAndServe(":80", mux)
```

Use CertMagic:

```go
// encrypted HTTPS with HTTP->HTTPS redirects - yay! 🔒😍
certmagic.HTTPS(ctx, []string{"example.com"}, mux)
```

That line of code will serve your HTTP router `mux` over HTTPS, complete with HTTP->HTTPS redirects. It obtains and renews TLS certificates, handles post-quantum ready ECDSA P-384 keys by default, and keeps your connections secure as long as your domain points to your server.

> **Note (`v1` branch):** This branch contains the CertMagic v1.0 beta API overhaul. `Storage` interfaces (`Storage`, `Locker`, `TryLocker`, `LockLeaseRenewer`, `FileStorage`, `StorageKeys`, and `storagetest`) remain unchanged so existing storage plugins continue to work without modification.


CertMagic - Automatic HTTPS using Let's Encrypt
===============================================

## Menu

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
	- [Package Overview](#package-overview)
		- [Certificate authority](#certificate-authority)
		- [The `Manager` and `Policy` types](#the-manager-and-policy-types)
		- [Providing an email address](#providing-an-email-address)
		- [Rate limiting](#rate-limiting)
	- [Development and testing](#development-and-testing)
	- [Examples](#examples)
		- [Serving HTTP handlers with HTTPS](#serving-http-handlers-with-https)
		- [Starting a TLS listener](#starting-a-tls-listener)
		- [Getting a `tls.Config`](#getting-a-tlsconfig)
		- [Advanced use with `Manager`](#advanced-use-with-manager)
		- [Post-quantum and Merkle Tree Certificates (MTCs)](#post-quantum-and-merkle-tree-certificates-mtcs)
		- [Per-subject policies and hot reloading](#per-subject-policies-and-hot-reloading)
		- [Staggering key rotation](#staggering-key-rotation)
		- [Live-rotating mTLS client certificates](#live-rotating-mtls-client-certificates)
	- [Wildcard Certificates](#wildcard-certificates)
	- [Behind a load balancer (or in a cluster)](#behind-a-load-balancer-or-in-a-cluster)
- [The ACME Challenges](#the-acme-challenges)
	- [HTTP Challenge](#http-challenge)
	- [TLS-ALPN Challenge](#tls-alpn-challenge)
	- [DNS Challenge (`dns-01` and `dns-persist-01`)](#dns-challenge-dns-01-and-dns-persist-01)
- [On-Demand TLS](#on-demand-tls)
- [Storage](#storage)
- [Events](#events)
- [ZeroSSL](#zerossl)
- [Migrating from v0.x to v1.0](#migrating-from-v0x-to-v10)
- [FAQ](#faq)
- [Contributing](#contributing)
- [Project History](#project-history)
- [Credits and License](#credits-and-license)


## Features

- Fully automated certificate management including issuance, renewal, and revocation
- One-line, fully managed HTTPS servers with HTTP->HTTPS redirects
- Unified `Manager` + pure-data `Policy` architecture with zero mutable package globals
- Post-quantum ready out of the box:
	- ECDSA P-384 default private keys (with full support for ML-DSA-44, ML-DSA-65, ML-DSA-87, Ed25519, ECDSA, and RSA)
	- One-line `PQC: certmagic.PQCPreferred` for automatic dual classical + opportunistic Merkle Tree Certificate (MTC) management
	- Background polling of deferred `acme-optional-alternate` chains (HTTP 202 `Retry-After`) such as landmark-relative MTCs
	- Trust Anchor ID (TAI) tracking (`Manager.TrustAnchorIDs`) and TAI-safe default certificate selection
	- `Policy.AdditionalCerts` escape hatch for arbitrary multi-certificate / multi-key management per domain
- Multiple issuers supported with fallback and redundancy
- Solves HTTP-01, TLS-ALPN-01, DNS-01, and `dns-persist-01` (`draft-ietf-acme-dns-persist-04`) challenges
- Zero Zap, ZeroSSL, `miekg/dns`, or `libdns` dependencies in the root package:
	- Standard library `log/slog` logging throughout
	- Optional `github.com/caddyserver/certmagic/dns` and `github.com/caddyserver/certmagic/zerossl` subpackages
- Powered by [ACMEz](https://github.com/mholt/acmez/v3)
- Full support for [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) (ACME Renewal Information; ARI) including `Replaces`
- Pluggable storage backends (default: local file system) with optional local read-through caching (`LocalCache`)
- Distributed challenge solving and active locking for clusters/fleets behind load balancers
- On-demand issuance during TLS handshakes with pluggable `DecisionFunc` and external `CertificateProvider` hooks
- Typed lifecycle events (`EventKind`, `Event`)
- Unmanaged certificate serving and atomic hot-reload syncing (`SyncUnmanaged`)
- Live-rotating client certificates (`GetClientCertificate`)


## Requirements

0. ACME server (can be a publicly-trusted CA, or your own)
1. Public DNS name(s) you control
2. Server reachable from public Internet (or use the DNS challenge)
3. Control over port 80 (HTTP) and/or 443 (HTTPS), or use the DNS challenge
4. Persistent storage (typically the local file system, or a distributed `Storage` backend)
5. Go 1.27 or newer

**_Before using this library, your domain names MUST be pointed (A/AAAA records) at your server (unless you use the DNS challenge)!_**


## Installation

```bash
$ go get github.com/caddyserver/certmagic
```

Optional subpackages:

```bash
$ go get github.com/caddyserver/certmagic/dns
$ go get github.com/caddyserver/certmagic/zerossl
```


## Usage

### Package Overview

#### Certificate authority

CertMagic uses Let's Encrypt by default, and works with any RFC 8555 ACME CA. Common CA directory constants are exported in the root package, including `LetsEncryptStagingCA`, `LetsEncryptProductionCA`, `ZeroSSLProductionCA`, `GoogleTrustStagingCA`, and `GoogleTrustProductionCA`.

#### The `Manager` and `Policy` types

CertMagic v1 collapses the old `Cache`, `Config`, `Default`, `DefaultACME`, and `NewACMEIssuer` types into two core primitives:

- **`*certmagic.Manager`**: A long-lived runtime instance that owns the in-memory certificate cache, background maintenance loop, renewal backoff, storage lock tracking, and an instance-scoped `*certmagic.ChallengeRegistry`. Create one with `certmagic.New(certmagic.Options{...})` and shut it down cleanly with `defer mgr.Close(ctx)`.
- **`certmagic.Policy`**: A pure-data struct describing how certificates for a subject should be obtained, renewed, validated, and selected (issuers, key type, PQC mode, on-demand rules, storage overrides, events, OCSP, renewal window, etc.).

For simple apps where all domains share one policy, set `Options.Policy`. For multi-tenant or Caddy-style apps where different domains use different issuers, storage, or on-demand rules, set `Options.PolicyForSubject`.

#### Providing an email address

Configure `Account.Email` on your `ACMEIssuer`. Leaving `Email` empty lets CertMagic reuse a previously discovered email or the most recent stored account for that CA without overwriting existing contacts.

#### Rate limiting

To avoid firehosing CA endpoints, `ACMEIssuer` enforces a per-CA sliding-window rate limiter by default (up to 10 issuance transactions every 10 seconds), configurable via `ACMEIssuer.RateLimit`. Failed attempts are retried with exponential backoff, optionally testing against `TestCA` on retries before hitting production.


### Development and Testing

Let's Encrypt enforces [strict rate limits](https://letsencrypt.org/docs/rate-limits/) on its production endpoint. While developing and testing, point `ACMEIssuer.CA` at `certmagic.LetsEncryptStagingCA`.


### Examples

#### Serving HTTP handlers with HTTPS

```go
err := certmagic.HTTPS(ctx, []string{"example.com", "www.example.com"}, mux)
if err != nil {
	return err
}
```

This starts HTTP (port 80) and HTTPS (port 443) listeners, redirects HTTP to HTTPS, solves challenges, and shuts down cleanly when `ctx` is canceled.

#### Starting a TLS listener

```go
ln, err := certmagic.Listen(ctx, []string{"example.com"})
if err != nil {
	return err
}
defer ln.Close()
```

#### Getting a `tls.Config`

```go
tlsConfig, err := certmagic.TLS(ctx, []string{"example.com"})
if err != nil {
	return err
}
tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)
```

#### Advanced use with `Manager`

```go
acmeIssuer := &certmagic.ACMEIssuer{
	CA: certmagic.LetsEncryptStagingCA,
	Account: certmagic.ACMEAccountConfig{
		Email:  "you@yours.com",
		Agreed: true,
	},
}

mgr, err := certmagic.New(certmagic.Options{
	Storage: &certmagic.FileStorage{Path: "/var/lib/myapp/certs"},
	Logger:  slog.Default(),
	Policy: certmagic.Policy{
		Issuers: []certmagic.Issuer{acmeIssuer},
		PQC:     certmagic.PQCPreferred,
	},
})
if err != nil {
	return err
}
defer mgr.Close(context.Background())

if err := mgr.Manage(ctx, []string{"example.com", "sub.example.com"}); err != nil {
	return err
}

tlsConfig := mgr.TLSConfig()
tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)

// Wrap your port-80 HTTP handler to solve HTTP-01 challenges for all issuers in mgr:
httpHandler := mgr.HTTPChallengeHandler(mux)
```

Notice that `ACMEIssuer` is just a plain struct—no `NewACMEIssuer` helper or global template copying is required. Pass `certmagic.WithAsync()` to `mgr.Manage` to obtain/renew certificates asynchronously in the background.

#### Post-quantum and Merkle Tree Certificates (MTCs)

CertMagic defaults to ECDSA P-384 keys (`certmagic.P384`) for strong classical security.

To prepare for post-quantum authentication and Merkle Tree Certificates (MTCs) without complex multi-certificate wiring, set one field on your `Policy`:

```go
Policy: certmagic.Policy{
	Issuers: []certmagic.Issuer{acmeIssuer},
	PQC:     certmagic.PQCPreferred,
}
```

When `PQC` is set to `PQCPreferred`:

1. CertMagic manages your normal classical certificate (ECDSA P-384 by default) as the reliable fallback.
2. If your `ACMEIssuer` CA advertises an MTC ACME profile (such as `"mtcshortlived"`, or an explicit `ACMEIssuer.MTCProfile`), CertMagic opportunistically manages a companion ML-DSA-44 MTC alongside the classical certificate. Failure of the optional MTC never blocks or breaks classical issuance.
3. Deferred `acme-optional-alternate` chains (e.g., landmark-relative signatureless MTCs returning HTTP 202 `Retry-After`) are automatically polled in the background, validated, persisted next to the primary certificate, and exposed via `mgr.TrustAnchorIDs(subject)`.
4. `DefaultCertificateSelector` automatically ranks client-supported certificates and **never** serves an MTC to a client that has not negotiated a matching Trust Anchor ID.

Power users who need explicit multi-certificate slots per domain (for example, dual ECDSA P-384 + RSA-3072 or ML-DSA-65 from distinct issuers) can configure `Policy.AdditionalCerts []certmagic.CertSpec`.

#### Per-subject policies and hot reloading

Use `Options.PolicyForSubject` to route different domains or IP addresses to different policies (each with its own `Issuers`, `Storage`, `LocalCache`, `OnDemand`, or `CertSelection`):

```go
mgr, err := certmagic.New(certmagic.Options{
	Storage: defaultStorage,
	PolicyForSubject: func(ctx context.Context, subject string) (*certmagic.Policy, error) {
		if strings.EqualFold(subject, "tunnel.example.com") || certmagic.MatchWildcard(subject, "*.tunnel.example.com") {
			return managedPolicy, nil
		}
		return onDemandPolicy, nil
	},
})
```

`PolicyForSubject` is always invoked outside internal cache locks so your callback can safely read application state or inspect `mgr`.

To hot-reload policies, logger, or cache capacity without dropping active handshakes or cached certificates, call `mgr.Reconfigure(...)`. To reconcile unmanaged certificates on reload, call `mgr.SyncUnmanaged(ctx, certs)`.

#### Staggering key rotation

To migrate keys (for example, P-256 to P-384) across a cluster over a rollout window, use `Policy.RenewAt` (which receives the full parsed certificate chain) together with `KeyType: certmagic.P384`:

```go
start := time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)
const rollout = 3 * 24 * time.Hour

policy := certmagic.Policy{
	KeyType: certmagic.P384,
	RenewAt: func(chain []*x509.Certificate) time.Time {
		for _, cert := range chain {
			if key, ok := cert.PublicKey.(*ecdsa.PublicKey); ok && key.Curve == elliptic.P256() {
				sum := sha256.Sum256(chain[0].RawSubjectPublicKeyInfo)
				offset := binary.BigEndian.Uint64(sum[:8]) % uint64(rollout)
				return start.Add(time.Duration(offset))
			}
		}
		return time.Time{}
	},
}
```

#### Live-rotating mTLS client certificates

Use `mgr.GetClientCertificate` on an outbound `tls.Config` so mTLS connections automatically pick up renewed certificates without restarting the client:

```go
clientTLS := &tls.Config{
	GetClientCertificate: mgr.GetClientCertificate("client.internal"),
}
```

### Wildcard Certificates

Let's Encrypt and most public CAs require a DNS challenge (`dns-01` or `dns-persist-01`) to issue wildcard certificates (`*.example.com`). See [DNS Challenge](#dns-challenge-dns-01-and-dns-persist-01) below.

### Behind a load balancer (or in a cluster)

CertMagic clusters automatically whenever multiple instances share the same `Storage` backend (such as a shared filesystem or distributed KV/database `Storage`). Challenge tokens, certificates, OCSP staples, and distributed locks are coordinated through `Storage`.

If you run multiple `Manager` instances in the same process that share port 80/443 listeners, pass a shared `certmagic.NewChallengeRegistry()` via `Options.Challenges` so every manager can answer in-process HTTP-01 and TLS-ALPN-01 challenges.


## The ACME Challenges

CertMagic enables HTTP-01 and TLS-ALPN-01 by default and randomizes/rotates enabled challenges for resiliency. Configuring a DNS solver (`DNS01Solver` or `DNSPersist01Solver`) uses DNS challenges exclusively unless other solvers are also explicitly enabled.

### HTTP Challenge

Wrap your port-80 `http.Handler` with `mgr.HTTPChallengeHandler(mux)`, or call `mgr.HandleHTTPChallenge(w, r)` inside your own handler:

```go
http.ListenAndServe(":80", mgr.HTTPChallengeHandler(mux))
```

### TLS-ALPN Challenge

Use `mgr.TLSConfig()` on your port-443 listener, or wire `GetCertificate` and `acmez.ACMETLS1Protocol` into your existing `tls.Config`:

```go
myTLSConfig.GetCertificate = mgr.GetCertificate
myTLSConfig.NextProtos = append(myTLSConfig.NextProtos, acmez.ACMETLS1Protocol)
```

### DNS Challenge (`dns-01` and `dns-persist-01`)

DNS solvers live in the `github.com/caddyserver/certmagic/dns` subpackage and support all [libdns](https://github.com/libdns) providers.

**Standard `dns-01`:**

```go
import (
	"github.com/caddyserver/certmagic"
	cmDNS "github.com/caddyserver/certmagic/dns"
	"github.com/libdns/cloudflare"
)

acmeIssuer := &certmagic.ACMEIssuer{
	CA: certmagic.LetsEncryptProductionCA,
	Account: certmagic.ACMEAccountConfig{
		Email:  "you@yours.com",
		Agreed: true,
	},
	Challenges: certmagic.ACMEChallengeConfig{
		DNS01Solver: &cmDNS.DNS01Solver{
			DNSManager: cmDNS.DNSManager{
				DNSProvider: &cloudflare.Provider{APIToken: "topsecret"},
			},
		},
	},
}
```

**Persistent `dns-persist-01` (`draft-ietf-acme-dns-persist-04`):**

For zero-DNS-write renewals and short-lived / MTC certificates, register `dns.DNSPersist01Solver` under `ACMEChallengeConfig.Solvers`:

```go
Challenges: certmagic.ACMEChallengeConfig{
	Solvers: map[string]acmez.Solver{
		acme.ChallengeTypeDNSPersist01: &cmDNS.DNSPersist01Solver{
			DNSManager: cmDNS.DNSManager{
				DNSProvider: &cloudflare.Provider{APIToken: "topsecret"},
			},
			Wildcard: true,
		},
	},
}
```

`ACMEIssuer` automatically supplies the active ACME account via context (`certmagic.ACMEAccountFromContext`), computes the domain-bound `accountdigest=sha-256/...` TXT record, sends any configured `AncestorDomain` via `acmez.Payloader`, and leaves the persistent TXT record in place on `CleanUp` unless `RemoveOnCleanUp` is set.


## On-Demand TLS

Set `Policy.OnDemand` to obtain certificates dynamically during TLS handshakes. Always guard on-demand issuance with a `DecisionFunc` (or explicit allowlist via `Manage`) to prevent abuse:

```go
Policy: certmagic.Policy{
	Issuers: []certmagic.Issuer{acmeIssuer},
	OnDemand: &certmagic.OnDemandPolicy{
		DecisionFunc: func(ctx context.Context, name string) error {
			if !isAuthorizedCustomerDomain(ctx, name) {
				return fmt.Errorf("%w: %s", certmagic.ErrCertDenied, name)
			}
			return nil
		},
	},
}
```

Custom external certificate sources can be attached via `OnDemandPolicy.Providers` (`certmagic.CertificateProvider`).


## Storage

CertMagic requires persistent storage so certificates, accounts, and locks survive restarts. By default, CertMagic uses `FileStorage` in `$HOME/.local/share/certmagic` (or `$XDG_DATA_HOME/certmagic` / `%APPDATA%\certmagic` on Windows).

All `Storage` interfaces (`Storage`, `Locker`, `TryLocker`, `LockLeaseRenewer`, `KeyInfo`, `FileStorage`, `StorageKeys`) and the `github.com/caddyserver/certmagic/storagetest` conformance suite remain backward-compatible in v1.0 beta.

### Externally managed ACME account keys

If an HSM or KMS holds your ACME account key, pass a concurrency-safe `crypto.Signer` (RSA, ECDSA P-256/P-384/P-521, or ML-DSA-44/65/87) via `ACMEAccountConfig.Key`:

```go
issuer := &certmagic.ACMEIssuer{
	CA: certmagic.LetsEncryptProductionCA,
	Account: certmagic.ACMEAccountConfig{
		Email:  "admin@example.com",
		Agreed: true,
		Key:    hsmSigner,
	},
}
```


## Events

Subscribe to lifecycle events by setting `Policy.OnEvent` (`certmagic.EventHandler`). Events use typed `EventKind` constants and a structured `Event` value:

- `EventTLSGetCertificate` — TLS handshake `GetCertificate` started (return an error to abort)
- `EventCertObtaining` — certificate issuance or renewal starting (return an error to abort)
- `EventCertObtained` — certificate obtained and stored
- `EventCertFailed` — issuance or renewal failed across all issuers
- `EventCachedManagedCert` — managed certificate loaded into cache
- `EventCachedUnmanagedCert` — unmanaged certificate loaded into cache
- `EventCertOCSPRevoked` — OCSP indicated certificate revocation
- `EventAlternateFetched` — deferred optional alternate chain (e.g., landmark-relative MTC) fetched and cached


## ZeroSSL

ZeroSSL works via ACME (`certmagic.ZeroSSLProductionCA` with EAB in `ACMEAccountConfig.ExternalAccount`) or via ZeroSSL's HTTP API using the `github.com/caddyserver/certmagic/zerossl` subpackage:

```go
import (
	"github.com/caddyserver/certmagic"
	"github.com/caddyserver/certmagic/zerossl"
)

mgr, err := certmagic.New(certmagic.Options{
	Policy: certmagic.Policy{
		Issuers: []certmagic.Issuer{
			&zerossl.ZeroSSLIssuer{APIKey: "<your ZeroSSL API key>"},
		},
	},
})
```


## Migrating from v0.x to v1.0

| v0.x API | v1.0 API |
| --- | --- |
| `NewCache` + `New` / `NewDefault` + `Default` | `certmagic.New(certmagic.Options{...})` returning `*certmagic.Manager` + `Policy` |
| `cache.Stop()` + `CleanUpOwnLocks()` | `mgr.Close(ctx)` (stops maintenance, rate limiters, and releases locks across all storages) |
| `NewACMEIssuer(cfg, template)` + `DefaultACME` | `&certmagic.ACMEIssuer{...}` directly (zero copying, grouped sub-structs) |
| `cfg.ManageSync` / `cfg.ManageAsync` | `mgr.Manage(ctx, subjects)` / `mgr.Manage(ctx, subjects, certmagic.WithAsync())` |
| `cfg.ObtainCertSync` / `ObtainCertAsync` | `mgr.Obtain(ctx, subject, ...)` |
| `cfg.RenewCertSync` / `RenewCertAsync` | `mgr.Renew(ctx, subject, ...)` (plus `WithLiveCache()`, `WithRotateKey()`, `WithForce()`) |
| `cfg.CacheUnmanaged*` | `mgr.AddUnmanagedPEM` / `AddUnmanagedFile` / `AddUnmanagedTLS` + `mgr.SyncUnmanaged` |
| `OnDemandConfig` / `OnDemandConfig.Managers` (`Manager` interface) | `OnDemandPolicy` / `OnDemandPolicy.Providers` (`CertificateProvider` interface) |
| `Issuer.Issue(ctx, *x509.CertificateRequest)` | `Issuer.Issue(ctx, IssueRequest)` returning `*IssuedCertificate` (`IssuerEnv` passed per call) |
| `CSRCustomizer` | Build/customize CSR directly in `Issuer.Issue` using `BuildCSRTemplate` + `SignCSR` |
| `go.uber.org/zap` (`*zap.Logger`) | Standard library `log/slog` (`*slog.Logger`) |
| `OnEvent func(ctx, event string, data map[string]any)` | `OnEvent func(ctx context.Context, ev Event) error` |
| Root `DNS01Solver`, `DNSManager`, `ZeroSSLIssuer` | `github.com/caddyserver/certmagic/dns` and `github.com/caddyserver/certmagic/zerossl` |
| `HTTPS(domains, mux)` | `HTTPS(ctx, domains, mux)` |


## FAQ

### Can I use some of my own certificates while using CertMagic?

Yes! Use `mgr.AddUnmanagedPEM`, `mgr.AddUnmanagedFile`, `mgr.AddUnmanagedTLS`, or `mgr.SyncUnmanaged` to serve your own certificates alongside managed ones. Unmanaged certificates are not automatically renewed, though OCSP stapling is still maintained for eligible chains.

### Does CertMagic obtain multi-SAN certificates?

CertMagic manages one subject per certificate by default for reliability and clean lifecycle isolation, and supports serving multi-SAN unmanaged certificates.

### How can I listen on ports 80 and 443? Do I have to run as root?

On Linux, grant `cap_net_bind_service` to your binary:

```bash
$ sudo setcap cap_net_bind_service=+ep /path/to/your/binary
```


## Contributing

We welcome your contributions! Please see our **[contributing guidelines](https://github.com/caddyserver/certmagic/blob/master/.github/CONTRIBUTING.md)** for instructions.


## Project History

CertMagic is the core of Caddy's advanced TLS automation code, extracted into a library. The underlying ACME client implementation is [ACMEz](https://github.com/mholt/acmez/v3). CertMagic's code was originally a central part of Caddy even before Let's Encrypt entered public beta in 2015.

In the years since then, Caddy's TLS automation techniques have been widely adopted, tried and tested in production, and served millions of sites and secured trillions of connections.

Now, CertMagic is _the actual library used by Caddy_. It's incredibly powerful and feature-rich, but also easy to use for simple Go programs: one line of code can enable fully-automated HTTPS applications with HTTP->HTTPS redirects.

You can [watch a 2016 dotGo talk](https://youtu.be/KdX51QJWQTA) by the author of this library about using ACME to automate certificate management in Go programs:

[![Matthew Holt speaking at dotGo 2016 about ACME in Go](https://user-images.githubusercontent.com/1128849/49921557-2d506780-fe6b-11e8-97bf-6053b6b4eb48.png)](https://youtu.be/KdX51QJWQTA)


## Credits and License

CertMagic is licensed under the Apache 2.0 License. See [LICENSE.txt](LICENSE.txt) for details.

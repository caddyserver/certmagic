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
certmagic.HTTPS([]string{"example.com"}, mux)
```

That line of code will serve your HTTP router `mux` over HTTPS, complete with HTTP->HTTPS redirects. It obtains and renews the TLS certificates. It staples OCSP responses for greater privacy and security. As long as your domain name points to your server, CertMagic will keep its connections secure.

Compared to other ACME client libraries for Go, only CertMagic supports the full suite of ACME features, and no other library matches CertMagic's maturity and reliability.




CertMagic - Automatic HTTPS using Let's Encrypt
===============================================

## Menu

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
	- [Package Overview](#package-overview)
		- [Certificate authority](#certificate-authority)
		- [The `Config` type](#the-config-type)
		- [Defaults](#defaults)
		- [Providing an email address](#providing-an-email-address)
		- [Rate limiting](#rate-limiting)
	- [Development and testing](#development-and-testing)
	- [Examples](#examples)
		- [Serving HTTP handlers with HTTPS](#serving-http-handlers-with-https)
		- [Starting a TLS listener](#starting-a-tls-listener)
		- [Getting a tls.Config](#getting-a-tlsconfig)
		- [Advanced use](#advanced-use)
		- [Choosing an issuer during a TLS handshake](#choosing-an-issuer-during-a-tls-handshake)
			- [Different issuers for DNS names and IP addresses](#different-issuers-for-dns-names-and-ip-addresses)
		- [Staggering key rotation](#staggering-key-rotation)
	- [Wildcard Certificates](#wildcard-certificates)
	- [Behind a load balancer (or in a cluster)](#behind-a-load-balancer-or-in-a-cluster)
- [The ACME Challenges](#the-acme-challenges)
	- [HTTP Challenge](#http-challenge)
	- [TLS-ALPN Challenge](#tls-alpn-challenge)
	- [DNS Challenge](#dns-challenge)
- [On-Demand TLS](#on-demand-tls)
- [Storage](#storage)
- [Cache](#cache)
- [Events](#events)
- [ZeroSSL](#zerossl)
- [FAQ](#faq)
- [Contributing](#contributing)
- [Project History](#project-history)
- [Credits and License](#credits-and-license)


## Features

- Fully automated certificate management including issuance and renewal
- One-line, fully managed HTTPS servers
- Full control over almost every aspect of the system
- HTTP->HTTPS redirects
- Multiple issuers supported: get certificates from multiple sources/CAs for redundancy and resiliency
- Solves all 3 common ACME challenges: HTTP, TLS-ALPN, and DNS (and capable of others)
- Most robust error handling of _any_ ACME client
	- Challenges are randomized to avoid accidental dependence
	- Challenges are rotated to overcome certain network blockages
	- Robust retries for up to 30 days
	- Exponential backoff with carefully-tuned intervals
	- Retries with optional test/staging CA endpoint instead of production, to avoid rate limits
- Written in Go, a language with memory-safety guarantees
- Powered by [ACMEz](https://github.com/mholt/acmez), _the_ premier ACME client library for Go
- All [libdns](https://github.com/libdns) DNS providers work out-of-the-box
- Pluggable storage backends (default: file system)
- Pluggable key sources
- Wildcard certificates
- Automatic OCSP stapling ([done right](https://gist.github.com/sleevi/5efe9ef98961ecfb4da8#gistcomment-2336055)) [keeps your sites online!](https://twitter.com/caddyserver/status/1234874273724084226)
	- Will [automatically attempt](https://twitter.com/mholt6/status/1235577699541762048) to replace [revoked certificates](https://community.letsencrypt.org/t/2020-02-29-caa-rechecking-bug/114591/3?u=mholt)!
	- Staples stored to disk in case of responder outages
- Distributed solving of all challenges (works behind load balancers)
	- Highly efficient, coordinated management in a fleet
	- Active locking
	- Smart queueing
- Supports "on-demand" issuance of certificates (during TLS handshakes!)
	- Caddy / CertMagic pioneered this technology
	- Custom decision functions to regulate and throttle on-demand behavior
- Optional event hooks for observation
- One-time private keys by default (new key for each cert) to discourage pinning and reduce scope of key compromise
- Works with any certificate authority (CA) compliant with the ACME specification RFC 8555
- Certificate revocation (please, only if private key is compromised)
- Must-Staple (optional; not default)
- Cross-platform support! Mac, Windows, Linux, BSD, Android...
- Scales to hundreds of thousands of names/certificates per instance
- Use in conjunction with your own certificates
- Full support for [RFC 9773](https://datatracker.ietf.org/doc/html/rfc9773) (ACME Renewal Information; ARI) extension


## Requirements

0. ACME server (can be a publicly-trusted CA, or your own)
1. Public DNS name(s) you control
2. Server reachable from public Internet
	- Or use the DNS challenge to waive this requirement
3. Control over port 80 (HTTP) and/or 443 (HTTPS)
	- Or they can be forwarded to other ports you control
	- Or use the DNS challenge to waive this requirement
	- (This is a requirement of the ACME protocol, not a library limitation)
4. Persistent storage
	- Typically the local file system (default)
	- Other integrations available/possible
5. Go 1.21 or newer

**_Before using this library, your domain names MUST be pointed (A/AAAA records) at your server (unless you use the DNS challenge)!_**


## Installation

```bash
$ go get github.com/caddyserver/certmagic
```


## Usage

### Package Overview

#### Certificate authority

This library uses Let's Encrypt by default, but you can use any certificate authority that conforms to the ACME specification. Known/common CAs are provided as consts in the package, for example `LetsEncryptStagingCA` and `LetsEncryptProductionCA`.

#### The `Config` type

The `certmagic.Config` struct is how you can wield the power of this fully armed and operational battle station. However, an empty/uninitialized `Config` is _not_ a valid one! In time, you will learn to use the force of `certmagic.NewDefault()` as I have.

#### Defaults

The default `Config` value is called `certmagic.Default`. Change its fields to suit your needs, then call `certmagic.NewDefault()` when you need a valid `Config` value. In other words, `certmagic.Default` is a template and is not valid for use directly.

You can set the default values easily, for example: `certmagic.Default.Issuer = ...`.

Similarly, to configure ACME-specific defaults, use `certmagic.DefaultACME`.

The high-level functions in this package (`HTTPS()`, `Listen()`, `ManageSync()`, and `ManageAsync()`) use the default config exclusively. This is how most of you will interact with the package. This is suitable when all your certificates are managed the same way. However, if you need to manage certificates differently depending on their name, you will need to make your own cache and configs (keep reading).


#### Providing an email address

Set `certmagic.DefaultACME.Email` before creating issuers, or set `Email` on an individual `certmagic.ACMEIssuer`. If you use different contacts for different customers, specify the address on each issuer.

An empty `Email` lets CertMagic choose an address. It checks the package default, an address previously discovered in this process, and finally the most recent account in storage for that CA. Leaving the field empty does not clear a stored account contact.


#### Rate limiting

To avoid firehosing the CA's servers, CertMagic has built-in rate limiting. Currently, its default limit is up to 10 transactions (obtain or renew) every 1 minute (sliding window). This can be changed by setting the `RateLimitEvents` and `RateLimitEventsWindow` variables, if desired.

The CA may still enforce their own rate limits, and there's nothing (well, nothing ethical) CertMagic can do to bypass them for you.

Additionally, CertMagic will retry failed validations with exponential backoff for up to 30 days, with a reasonable maximum interval between attempts (an "attempt" means trying each enabled challenge type once).


### Development and Testing

Note that Let's Encrypt imposes [strict rate limits](https://letsencrypt.org/docs/rate-limits/) at its production endpoint, so using it while developing your application may lock you out for a few days if you aren't careful!

While developing your application and testing it, use [their staging endpoint](https://letsencrypt.org/docs/staging-environment/) which has much higher rate limits. Even then, don't hammer it: but it's much safer for when you're testing. When deploying, though, use their production CA because their staging CA doesn't issue trusted certificates.

To use staging, set `certmagic.DefaultACME.CA = certmagic.LetsEncryptStagingCA` or set `CA` of every `ACMEIssuer` struct.



### Examples

There are many ways to use this library. We'll start with the highest-level (simplest) and work down (more control).

All these high-level examples use `certmagic.Default` and `certmagic.DefaultACME` for the config and the default cache and storage for serving up certificates.

First, we'll follow best practices and do the following:

```go
// read and agree to your CA's legal documents
certmagic.DefaultACME.Agreed = true

// provide an email address
certmagic.DefaultACME.Email = "you@yours.com"

// use the staging endpoint while we're developing
certmagic.DefaultACME.CA = certmagic.LetsEncryptStagingCA
```

For fully-functional program examples, check out [this X thread](https://x.com/mholt6/status/1073103805112147968) (or read it [unrolled into a single post](https://threadreaderapp.com/thread/1073103805112147968.html)). (Note that the package API has changed slightly since these posts.)


#### Serving HTTP handlers with HTTPS

```go
err := certmagic.HTTPS([]string{"example.com", "www.example.com"}, mux)
if err != nil {
	return err
}
```

This starts HTTP and HTTPS listeners and redirects HTTP to HTTPS!

#### Starting a TLS listener

```go
ln, err := certmagic.Listen([]string{"example.com"})
if err != nil {
	return err
}
```


#### Getting a tls.Config

```go
tlsConfig, err := certmagic.TLS([]string{"example.com"})
if err != nil {
	return err
}
// be sure to customize NextProtos if serving a specific
// application protocol after the TLS handshake, for example:
tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)
```


#### Advanced use

For more control (particularly, if you need a different way of managing each certificate), you'll make and use a `Cache` and a `Config` like so:

```go
// First make a pointer to a Cache as we need to reference the same Cache in
// GetConfigForCert below.
var cache *certmagic.Cache
cache = certmagic.NewCache(certmagic.CacheOptions{
	GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
		// Here we use New to get a valid Config associated with the same cache.
		// The provided Config is used as a template and will be completed with
		// any defaults that are set in the Default config.
		return certmagic.New(cache, certmagic.Config{
			// ...
		}), nil
	},
})
defer cache.Stop()

magic := certmagic.New(cache, certmagic.Config{
	// any customizations you need go here
})

myACME := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
	CA:     certmagic.LetsEncryptStagingCA,
	Email:  "you@yours.com",
	Agreed: true,
	// plus any other customizations you need
})

magic.Issuers = []certmagic.Issuer{myACME}

// this obtains certificates or renews them if necessary
err := magic.ManageSync(context.TODO(), []string{"example.com", "sub.example.com"})
if err != nil {
	return err
}

// to use its certificates and solve the TLS-ALPN challenge,
// you can get a TLS config to use in a TLS listener!
tlsConfig := magic.TLSConfig()

// be sure to customize NextProtos if serving a specific
// application protocol after the TLS handshake, for example:
tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)

//// OR ////

// if you already have a TLS config you don't want to replace,
// we can simply set its GetCertificate field and append the
// TLS-ALPN challenge protocol to the NextProtos
myTLSConfig.GetCertificate = magic.GetCertificate
myTLSConfig.NextProtos = append(myTLSConfig.NextProtos, acmez.ACMETLS1Protocol)

// the HTTP challenge has to be handled by your HTTP server;
// if you don't have one, you should have disabled it earlier
// when you made the certmagic.Config
httpMux = myACME.HTTPChallengeHandler(httpMux)
```


#### Choosing an issuer during a TLS handshake

Create one `certmagic.Config` per issuance policy. A policy can serve many names, including names added after startup. For example, a tunnel service might manage its own domain and wildcard at startup, then issue certificates on demand for verified customer domains.

Use the same routing rule in two places.

- During a handshake, the TLS server calls `GetCertificate`. Select the config that should handle the requested name, even if the cache is empty.
- During maintenance, the shared cache calls `GetConfigForCert` for an existing certificate. Return the config responsible for that certificate.

The example assumes the package defaults are unchanged. Supply persistent `storage`, an ACME issuer template `dns` with a DNS-01 solver for the service zone, and a `customer` issuer template configured for the challenges your customers can complete. The `allowCustomer` function must return nil only for domains your application has authorized. Keep the cache running for the lifetime of the server.

```go
const service = "tunnel.example.com"
const wildcard = "*.tunnel.example.com"

var managed, onDemand *certmagic.Config
choose := func(name string) *certmagic.Config {
	if strings.EqualFold(name, service) || certmagic.MatchWildcard(name, wildcard) {
		return managed
	}
	return onDemand
}

cache := certmagic.NewCache(certmagic.CacheOptions{
	GetConfigForCert: func(cert certmagic.Certificate) (*certmagic.Config, error) {
		if len(cert.Names) == 0 {
			return nil, errors.New("certificate has no names")
		}
		return choose(cert.Names[0]), nil
	},
})
defer cache.Stop()

managed = certmagic.New(cache, certmagic.Config{Storage: storage})
managed.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(managed, dns)}
onDemand = certmagic.New(cache, certmagic.Config{
	Storage:  storage,
	OnDemand: &certmagic.OnDemandConfig{DecisionFunc: allowCustomer},
})
onDemand.Issuers = []certmagic.Issuer{certmagic.NewACMEIssuer(onDemand, customer)}

if err := managed.ManageAsync(ctx, []string{service, wildcard}); err != nil {
	return err
}

tlsConfig := managed.TLSConfig()
tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if hello.ServerName == "" {
		return nil, errors.New("this service requires SNI")
	}
	return choose(hello.ServerName).GetCertificate(hello)
}
```

Use `tlsConfig` on the listener and add your application's ALPN protocols to `NextProtos`. For HTTP-01, route challenge requests to the corresponding issuer's HTTP challenge handler. Setting `DNS01Solver` on an ACME issuer makes it use DNS-01 exclusively. Both configs can use the same DNS provider if it can update the required challenge records.

To add a customer domain, update the data consulted by `allowCustomer`. If you know the name at enrollment and want issuance to start immediately, you can instead call `ManageAsync` on a config with on-demand TLS disabled.

A shared cache can serve a matching certificate that another config loaded. A cache hit can bypass `DecisionFunc`, so enforce application access separately. Use separate caches if certificates must be isolated by policy.

##### Different issuers for DNS names and IP addresses

Both configs can enable on-demand TLS. Give each its own issuer list and permission check, then route by `certmagic.SubjectIsIP(name)` instead of matching the service zone. You can use different issuer types for each list.

Clients connecting by IP often omit SNI. Replace the empty-SNI rejection above with an explicit policy for the listener. If the connection's local address represents the intended certificate IP, route an empty SNI to the IP config with `DefaultServerName` unset. CertMagic can then use the local IP. Behind a proxy or NAT, that address may be private or unrelated to the public endpoint. Only authorize IPs your application is configured to serve.


#### Staggering key rotation

To migrate P-256 certificates to P-384 over three days, choose a fixed UTC start in the future and use the same value across the cluster. Hashing each public key gives it a stable offset across checks and restarts.

Set these defaults before creating any configs. If you use separate configs, apply the policy to the one returned by `GetConfigForCert` as well as the one used for handshakes.

```go
start := time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC) // replace with your rollout date
const rollout = 3 * 24 * time.Hour

certmagic.Default.KeySource = certmagic.StandardKeyGenerator{KeyType: certmagic.P384}
certmagic.Default.ReusePrivateKeys = false
certmagic.Default.RenewAt = func(leaf *x509.Certificate) time.Time {
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return time.Time{}
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	offset := binary.BigEndian.Uint64(sum[:8]) % uint64(rollout)
	return start.Add(time.Duration(offset))
}
```

This example uses `crypto/ecdsa`, `crypto/elliptic`, `crypto/sha256`, `crypto/x509`, `encoding/binary`, and `time`. Leave key reuse disabled on each config so renewal generates a new key. The P-384 replacement no longer matches the policy.

CertMagic checks the schedule during regular maintenance or, for on-demand certificates, when a client connects. Idle names may rotate later. ARI and expiration can still trigger earlier renewal. The spread is approximate. A start more than three days in the past makes all remaining P-256 certificates eligible immediately.


### Customizing certificate requests

An issuer can implement `certmagic.CSRCustomizer` to request additional subject fields or extensions. For example, a private CA might require an organizational unit on a client certificate.

```go
func (iss *PrivateIssuer) CustomizeCSR(ctx context.Context, csr *x509.CertificateRequest) error {
	csr.Subject.OrganizationalUnit = []string{"Operations"}
	return nil
}
```

CertMagic calls this method after the issuer's precheck on both issuance and renewal, including background renewals, and then signs the request. It already has the managed name as SAN, and the Must-Staple extension if enabled. Both must be kept as they are, without adding other names, otherwise this issuer is skipped. Append to `ExtraExtensions` to add extensions, instead of replacing it. Other issuers receive their own requests without these customizations.


### Wildcard certificates

At time of writing (December 2018), Let's Encrypt only issues wildcard certificates with the DNS challenge. You can easily enable the DNS challenge with CertMagic for numerous providers (see the relevant section in the docs).


### Behind a load balancer (or in a cluster)

CertMagic runs effectively behind load balancers and/or in cluster/fleet environments. In other words, you can have 10 or 1,000 servers all serving the same domain names, all sharing certificates and OCSP staples.

To do so, simply ensure that each instance is using the same Storage. That is the sole criteria for determining whether an instance is part of a cluster.

The default Storage is implemented using the file system, so mounting the same shared folder is sufficient (see [Storage](#storage) for more on that)! If you need an alternate Storage implementation, feel free to use one, provided that all the instances use the _same_ one. :)

See [Storage](#storage) and the associated [pkg.go.dev](https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc#Storage) for more information!


## The ACME Challenges

This section describes how to solve the ACME challenges. Challenges are how you demonstrate to the certificate authority some control over your domain name, thus authorizing them to grant you a certificate for that name. [The great innovation of ACME](https://www.youtube.com/watch?v=KdX51QJWQTA) is that verification by CAs can now be automated, rather than having to click links in emails (who ever thought that was a good idea??).

If you're using the high-level convenience functions like `HTTPS()`, `Listen()`, or `TLS()`, the HTTP and/or TLS-ALPN challenges are solved for you because they also start listeners. However, if you're making a `Config` and you start your own server manually, you'll need to be sure the ACME challenges can be solved so certificates can be renewed.

The HTTP and TLS-ALPN challenges are the defaults because they don't require configuration from you, but they require that your server is accessible from external IPs on low ports. If that is not possible in your situation, you can enable the DNS challenge, which will disable the HTTP and TLS-ALPN challenges and use the DNS challenge exclusively.

Technically, only one challenge needs to be enabled for things to work, but using multiple is good for reliability in case a challenge is discontinued by the CA. This happened to the TLS-SNI challenge in early 2018&mdash;many popular ACME clients such as Traefik and Autocert broke, resulting in downtime for some sites, until new releases were made and patches deployed, because they used only one challenge; Caddy, however&mdash;this library's forerunner&mdash;was unaffected because it also used the HTTP challenge. If multiple challenges are enabled, they are chosen randomly to help prevent false reliance on a single challenge type. And if one fails, any remaining enabled challenges are tried before giving up.


### HTTP Challenge

Per the ACME spec, the HTTP challenge requires port 80, or at least packet forwarding from port 80. It works by serving a specific HTTP response that only the genuine server would have to a normal HTTP request at a special endpoint.

If you are running an HTTP server, solving this challenge is very easy: just wrap your handler in `HTTPChallengeHandler` _or_ call `SolveHTTPChallenge()` inside your own `ServeHTTP()` method.

For example, if you're using the standard library:

```go
mux := http.NewServeMux()
mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
	fmt.Fprintf(w, "Lookit my cool website over HTTPS!")
})

http.ListenAndServe(":80", myACME.HTTPChallengeHandler(mux))
```

If wrapping your handler is not a good solution, try this inside your `ServeHTTP()` instead:

```go
magic := certmagic.NewDefault()
myACME := certmagic.NewACMEIssuer(magic, certmagic.DefaultACME)

func ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if myACME.HandleHTTPChallenge(w, r) {
		return // challenge handled; nothing else to do
	}
	...
}
```

If you are not running an HTTP server, you should disable the HTTP challenge _or_ run an HTTP server whose sole job it is to solve the HTTP challenge.


### TLS-ALPN Challenge

Per the ACME spec, the TLS-ALPN challenge requires port 443, or at least packet forwarding from port 443. It works by providing a special certificate using a standard TLS extension, Application Layer Protocol Negotiation (ALPN), having a special value. This is the most convenient challenge type because it usually requires no extra configuration and uses the standard TLS port which is where the certificates are used, also.

This challenge is easy to solve: just use the provided `tls.Config` when you make your TLS listener:

```go
// use this to configure a TLS listener
tlsConfig := magic.TLSConfig()
```

Or make two simple changes to an existing `tls.Config`:

```go
myTLSConfig.GetCertificate = magic.GetCertificate
myTLSConfig.NextProtos = append(myTLSConfig.NextProtos, acmez.ACMETLS1Protocol}
```

Then just make sure your TLS listener is listening on port 443:

```go
ln, err := tls.Listen("tcp", ":443", myTLSConfig)
```


### DNS Challenge

The DNS challenge is perhaps the most useful challenge because it allows you to obtain certificates without your server needing to be publicly accessible on the Internet, and it's the only challenge by which Let's Encrypt will issue wildcard certificates.

This challenge works by setting a special record in the domain's zone. To do this automatically, your DNS provider needs to offer an API by which changes can be made to domain names, and the changes need to take effect immediately for best results. CertMagic supports [all DNS providers with `libdns` implementations](https://github.com/libdns)! It always cleans up the temporary record after the challenge completes.

To enable it, just set the `DNS01Solver` field on a `certmagic.ACMEIssuer` struct, or set the default `certmagic.ACMEIssuer.DNS01Solver` variable. For example, if my domains' DNS was served by Cloudflare:

```go
import "github.com/libdns/cloudflare"

certmagic.DefaultACME.DNS01Solver = &certmagic.DNS01Solver{
	DNSManager: certmagic.DNSManager{
		DNSProvider: &cloudflare.Provider{
			APIToken: "topsecret",
		},
	},
}
```

Now the DNS challenge will be used by default, and I can obtain certificates for wildcard domains, too. Enabling the DNS challenge disables the other challenges for that `certmagic.ACMEIssuer` instance.


## On-Demand TLS

Normally, certificates are obtained and renewed before a listener starts serving, and then those certificates are maintained throughout the lifetime of the program. In other words, the certificate names are static. But sometimes you don't know all the names ahead of time, or you don't want to manage all the certificates up front. This is where On-Demand TLS shines.

Originally invented for use in Caddy (which was the first program to use such technology), On-Demand TLS makes it possible and easy to serve certificates for arbitrary or specific names during the lifetime of the server. When a TLS handshake is received, CertMagic will read the Server Name Indication (SNI) value and either load and present that certificate in the ServerHello, or if one does not exist, it will obtain it from a CA right then-and-there.

Of course, this has some obvious security implications. You don't want to DoS a CA or allow arbitrary clients to fill your storage with spammy TLS handshakes. That's why, when you enable On-Demand issuance, you should set limits or policy to allow getting certificates. CertMagic has an implicit whitelist built-in which is sufficient for nearly everyone, but also has a more advanced way to control on-demand issuance.

The simplest way to enable on-demand issuance is to set the OnDemand field of a Config (or the default package-level value):

```go
certmagic.Default.OnDemand = new(certmagic.OnDemandConfig)
```

By setting this to a non-nil value, on-demand TLS is enabled for that config. For convenient security, CertMagic's high-level abstraction functions such as `HTTPS()`, `TLS()`, `ManageSync()`, `ManageAsync()`, and `Listen()` (which all accept a list of domain names) will whitelist those names automatically so only certificates for those names can be obtained when using the Default config. Usually this is sufficient for most users.

However, if you require advanced control over which domains can be issued certificates on-demand (for example, if you do not know which domain names you are managing, or just need to defer their operations until later), you should implement your own DecisionFunc:

```go
// if the decision function returns an error, a certificate
// may not be obtained for that name at that time
certmagic.Default.OnDemand = &certmagic.OnDemandConfig{
	DecisionFunc: func(name string) error {
		if name != "example.com" {
			return fmt.Errorf("not allowed")
		}
		return nil
	},
}
```

The [pkg.go.dev](https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc#OnDemandConfig) describes how to use this in full detail, so please check it out!


## Storage

CertMagic relies on storage to store certificates and other TLS assets (OCSP staple cache, coordinating locks, etc). Persistent storage is a requirement when using CertMagic: ephemeral storage will likely lead to rate limiting on the CA-side as CertMagic will always have to get new certificates.

By default, CertMagic stores assets in `$HOME/.local/share/certmagic` on Unix-like systems and `%APPDATA%\certmagic` on Windows. Setting `XDG_DATA_HOME` overrides either default and selects the `certmagic` subdirectory there. CertMagic creates the directory as needed, so make sure it can write there.

On Windows, existing installations keep using `.local\share\certmagic` under the user's home directory, even if both locations exist. CertMagic also uses this location if `APPDATA` is missing or relative. To migrate, stop all instances sharing the store, move the entire `certmagic` directory to `%APPDATA%\certmagic`, then restart them. If the destination already exists, check its contents before moving anything. Applications that configure their own storage, including Caddy, are unaffected.

The notion of a "cluster" or "fleet" of instances that may be serving the same site and sharing certificates, etc, is tied to storage. Simply, any instances that use the same storage facilities are considered part of the cluster. So if you deploy 100 instances of CertMagic behind a load balancer, they are all part of the same cluster if they share the same storage configuration. Sharing storage could be mounting a shared folder, or implementing some other distributed storage system such as a database server or KV store.

The easiest way to change the storage being used is to set `certmagic.Default.Storage` to a value that satisfies the [Storage interface](https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc#Storage). Keep in mind that a valid `Storage` must be able to implement some operations atomically in order to provide locking and synchronization.

To test a storage backend, import `github.com/caddyserver/certmagic/storagetest` in a `_test.go` file. Supply a fresh, isolated backend for each subtest. The suite writes and deletes keys and acquires locks, so use disposable test storage. For example, CertMagic tests its file backend like this.

```go
func TestFileStorage(t *testing.T) {
	storagetest.TestStorage(t, func(t *testing.T) certmagic.Storage {
		return &certmagic.FileStorage{Path: t.TempDir()}
	})
}
```

If you write a Storage implementation, please add it to the [project wiki](https://github.com/caddyserver/certmagic/wiki/Storage-Implementations) so people can find it!

### Native file locks

By default, FileStorage periodically refreshes a timestamp so other processes can recover stale locks. On Linux, macOS, FreeBSD, OpenBSD, NetBSD and DragonFly BSD you can opt into advisory file locks instead.

```go
certmagic.Default.Storage = &certmagic.FileStorage{
    Path: "/var/lib/certmagic",
    UseNativeLocks: true,
}
```

These have no timestamp and never become stale. On local filesystems, the kernel releases them when the process exits, even if it crashes. Until then, nobody else can get the lock, even if the process is paused or hangs. With the default locks, others would take over from a paused process after about 10 seconds, and both could write at the same time once it resumes.

Each lock name leaves a small, empty `.flock` file in the locks directory, even if no certificate could be obtained for it, so on-demand TLS should restrict which names are allowed. Removing or replacing these files while clients are active, for example by restoring a backup, can let two processes lock different files for the same name. Run all processes as the same user, since others may not be able to open existing lock files.

**Stop every user of the storage before switching modes.** The two protocols do not coordinate. Keep the default for mixed Windows and Unix deployments. Unsupported platforms return an error when native locking is requested. There is no automatic fallback.

On shared storage, verify that `flock` on one client excludes every other client using the actual mounts and protocols in your deployment. A successful local lock alone cannot establish this. Check recovery after disconnections too. Advisory locks cannot fence a client that has lost its lock or make a multi-file save atomic.


### Externally managed ACME account keys

If an HSM or KMS holds your ACME account key, supply a [`crypto.Signer`](https://pkg.go.dev/crypto#Signer) with a stable RSA or ECDSA public key. For example, given a CertMagic config `cfg` and a concurrency-safe `signer` from your provider:

```go
issuer := certmagic.NewACMEIssuer(cfg, certmagic.ACMEIssuer{
    CA:         certmagic.LetsEncryptProductionCA,
    Email:      "admin@example.com",
    AccountKey: signer,
})
cfg.Issuers = []certmagic.Issuer{issuer}
```

CertMagic looks up the account and registers it if the CA reports that it does not exist. To look up an existing account without registering it, use `issuer.GetAccountWithKey(ctx, signer)`. Supply the signer on each startup. CertMagic stores only the registration metadata for that account, separately for each directory URL and public key. The same signer is used for staging retries when a test CA is configured.

Use either `AccountKey` or `AccountKeyPEM`. ECDSA signers must return ASN.1 DER signatures. The provider manages account key rotation. This option leaves certificate private key generation and storage unchanged.

## Cache

All of the certificates in use are de-duplicated and cached in memory for optimal performance at handshake-time. This cache must be backed by persistent storage as described above.

All configs created by `certmagic.NewDefault()` share a private cache. For direct access to cache operations such as `RemoveManaged`, create your own cache up front and keep a reference to it. Set persistent storage on the config or through `certmagic.Default.Storage`.

For an application with a single configuration, the maintenance callback can return the same config used to serve certificates.

```go
var cfg *certmagic.Config
cache := certmagic.NewCache(certmagic.CacheOptions{
	GetConfigForCert: func(certmagic.Certificate) (*certmagic.Config, error) {
		return cfg, nil
	},
})
defer cache.Stop() // when the application shuts down
cfg = certmagic.New(cache, certmagic.Config{})

// Use cfg to manage certificates and serve TLS.

// Later, when a domain is removed from the application:
cache.RemoveManaged([]certmagic.SubjectIssuer{{Subject: "old.example.com"}})
```

`RemoveManaged` removes matching managed certificates from memory and stops their maintenance in this cache. It leaves the stored assets intact and does not revoke the certificates. If you use on-demand TLS, update your permission policy first so a later handshake cannot load or obtain a certificate for the removed domain.

## Logging conventions

| Field | Type | Meaning |
| --- | --- | --- |
| `identifier` | String | The individual name being requested, authorized, obtained or renewed. |
| `identifiers` | Array of strings | The names associated with a certificate, CSR or order, even when there is only one. |
| `subjects` | Array of strings | Names covered by the certificate being selected, cached or inspected. |
| `challenge_type` | String | The validation challenge type, such as `http-01` or `tls-alpn-01`. |
| `server_name` | String | Server name from the TLS handshake or the name used for an on-demand operation. |
| `remote` | String | Network address of the connecting peer. |
| `issuer_key` | String | CertMagic’s identifier for the configured issuer. |
| `ca` | String | ACME CA directory URL. |
| `managed` | Boolean | Whether CertMagic manages renewal of this certificate. |
| `hash` | String | Hash of the full certificate chain used to identify a cache entry. |
| `expiration` | Timestamp | When CertMagic considers the certificate expired. |
| `not_after` | Timestamp | The certificate’s inclusive X.509 validity end time. |
| `remaining` | Duration | Time until expiration, negative for expired certificates. |
| `distributed` | Boolean | Whether challenge data came from shared storage. |
| `lock_key` | String | Name of the storage lock used to coordinate an operation. |
| `ocsp_next_update` | Timestamp | OCSP response’s `NextUpdate` time. |
| `ari_retry_after` | Timestamp | When to check ACME Renewal Information (ARI) again, if specified by the CA. |

For example, a certificate selection log can show `"identifier": "www.example.com"` and `"subjects": ["*.example.com"]` together. To find most individual and resource-level operations for a name, check whether `identifier` equals the name or `identifiers` contains it. A few messages use other fields, like `subject`, `domain` or `host`.

### Updating log queries

Update filters and dashboards that use the previous field names. These changes apply only to structured logs. Event payloads are unchanged.

| Previous log field | New log field |
| --- | --- |
| `challenge` | `challenge_type` |
| `issuer` | `issuer_key` |
| `remote_addr` | `remote` |
| `sni` | `server_name` |
| `cert_hash` | `hash` |
| `lockKey` | `lock_key` |
| `sans`, `names` | `subjects` |
| `cert_expiry` (ARI), `not_after` (on-demand renewal failure) | `expiration` |
| `next_update` (OCSP) | `ocsp_next_update` |
| `next_update` (ARI), `next_ari_update`, `next_refresh` | `ari_retry_after` |
| `renewal_time` (ARI) | `selected_time` |

Raw X.509 `not_after` fields keep their name. In ARI logs, `expiration` replaces `cert_expiry` and reports the first second after the inclusive X.509 `NotAfter` timestamp.

## Events

(Events are new and still experimental, so they may change.)

CertMagic emits events when possible things of interest happen. Set the [`OnEvent` field of your `Config`](https://pkg.go.dev/github.com/caddyserver/certmagic#Config.OnEvent) to subscribe to events; ignore the ones you aren't interested in. Here are the events currently emitted along with their metadata you can use:

- **`cached_unmanaged_cert`** An unmanaged certificate was cached
	- `sans`: The subject names on the certificate
- **`cert_obtaining`** A certificate is about to be obtained
	- `renewal`: Whether this is a renewal
	- `identifier`: The name on the certificate
	- `forced`: Whether renewal is being forced (if renewal)
	- `remaining`: Time left on the certificate (if renewal)
	- `issuer`: The previous or current issuer
- **`cert_obtained`** A certificate was successfully obtained
	- `renewal`: Whether this is a renewal
	- `identifier`: The name on the certificate
	- `remaining`: Time left on the certificate (if renewal)
	- `issuer`: The previous or current issuer
	- `storage_path`: The path to the folder containing the cert resources within storage
	- `private_key_path`: The path to the private key file in storage
	- `certificate_path`: The path to the public key file in storage
	- `metadata_path`: The path to the metadata file in storage
- **`cert_failed`** An attempt to obtain a certificate failed
	- `renewal`: Whether this is a renewal
	- `identifier`: The name on the certificate
	- `remaining`: Time left on the certificate (if renewal)
	- `issuers`: The issuer(s) tried
	- `error`: The (final) error message
- **`tls_get_certificate`** The GetCertificate phase of a TLS handshake is under way
	- `client_hello`: The tls.ClientHelloInfo struct
- **`cert_ocsp_revoked`** A certificate's OCSP indicates it has been revoked
	- `subjects`: The subject names on the certificate
	- `certificate`: The Certificate struct
	- `reason`: The OCSP revocation reason
	- `revoked_at`: When the certificate was revoked

`OnEvent` can return an error. Some events may be aborted by returning an error. For example, returning an error from `cert_obtained` can cancel obtaining the certificate. Only return an error from `OnEvent` if you want to abort program flow.

## ZeroSSL

ZeroSSL has both ACME and HTTP API services for getting certificates. CertMagic works with both of them.

To use ZeroSSL's ACME server, configure CertMagic with an [`ACMEIssuer`](https://pkg.go.dev/github.com/caddyserver/certmagic#ACMEIssuer) like you would with any other ACME CA (just adjust the directory URL). External Account Binding (EAB) is required for ZeroSSL. You can use the [ZeroSSL API](https://pkg.go.dev/github.com/caddyserver/zerossl) to generate one, or your account dashboard.

To use ZeroSSL's API instead, use the [`ZeroSSLIssuer`](https://pkg.go.dev/github.com/caddyserver/certmagic#ZeroSSLIssuer). Here is a simple example:

```go
magic := certmagic.NewDefault()

magic.Issuers = []certmagic.Issuer{
	certmagic.ZeroSSLIssuer{
		APIKey: "<your ZeroSSL API key>",
	}),
}

err := magic.ManageSync(ctx, []string{"example.com"})
```

## FAQ

### Can I use some of my own certificates while using CertMagic?

Yes, just call the relevant method on the `Config` to add your own certificate to the cache:

- [`CacheUnmanagedCertificatePEMBytes()`](https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc#Config.CacheUnmanagedCertificatePEMBytes)
- [`CacheUnmanagedCertificatePEMFile()`](https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc#Config.CacheUnmanagedCertificatePEMFile)
- [`CacheUnmanagedTLSCertificate()`](https://pkg.go.dev/github.com/caddyserver/certmagic?tab=doc#Config.CacheUnmanagedTLSCertificate)

For PEM input, put the leaf certificate first, followed by its intermediates in chain order. Supply the matching private key separately and check the error returned by the cache method. To see which chain a client actually receives, run `openssl s_client -connect example.com:443 -servername example.com -showcerts` with your hostname. If multiple certificates cover that name, compare the served leaf with the one you loaded.

Keep in mind that unmanaged certificates are (obviously) not renewed for you, so you'll have to replace them when you do. However, OCSP stapling is performed even for unmanaged certificates that qualify.


### Does CertMagic obtain SAN certificates?

Technically all certificates these days are SAN certificates because CommonName is deprecated. But if you're asking whether CertMagic issues and manages certificates with multiple SANs, the answer is no. But it does support serving them, if you provide your own.


### How can I listen on ports 80 and 443? Do I have to run as root?

On Linux, you can use `setcap` to grant your binary the permission to bind low ports:

```bash
$ sudo setcap cap_net_bind_service=+ep /path/to/your/binary
```

and then you will not need to run with root privileges.


## Contributing

We welcome your contributions! Please see our **[contributing guidelines](https://github.com/caddyserver/certmagic/blob/master/.github/CONTRIBUTING.md)** for instructions.


## Project History

CertMagic is the core of Caddy's advanced TLS automation code, extracted into a library. The underlying ACME client implementation is [ACMEz](https://github.com/mholt/acmez/v3). CertMagic's code was originally a central part of Caddy even before Let's Encrypt entered public beta in 2015.

In the years since then, Caddy's TLS automation techniques have been widely adopted, tried and tested in production, and served millions of sites and secured trillions of connections.

Now, CertMagic is _the actual library used by Caddy_. It's incredibly powerful and feature-rich, but also easy to use for simple Go programs: one line of code can enable fully-automated HTTPS applications with HTTP->HTTPS redirects.

Caddy is known for its robust HTTPS+ACME features. When ACME certificate authorities have had outages, in some cases Caddy was the only major client that didn't experience any downtime. Caddy can weather OCSP outages lasting days, or CA outages lasting weeks, without taking your sites offline.

Caddy was also the first to sport "on-demand" issuance technology, which obtains certificates during the first TLS handshake for an allowed SNI name.

Consequently, CertMagic brings all these (and more) features and capabilities right into your own Go programs.

You can [watch a 2016 dotGo talk](https://youtu.be/KdX51QJWQTA) by the author of this library about using ACME to automate certificate management in Go programs:

[![Matthew Holt speaking at dotGo 2016 about ACME in Go](https://user-images.githubusercontent.com/1128849/49921557-2d506780-fe6b-11e8-97bf-6053b6b4eb48.png)](https://youtu.be/KdX51QJWQTA)



## Credits and License

CertMagic is a project by [Matthew Holt](https://x.com/mholt6), who is the author; and various contributors, who are credited in the commit history of either CertMagic or Caddy.

CertMagic is licensed under Apache 2.0, an open source license. For convenience, its main points are summarized as follows (but this is no replacement for the actual license text):

- The author owns the copyright to this code
- Use, distribute, and modify the software freely
- Private and internal use is allowed
- License text and copyright notices must stay intact and be included with distributions
- Any and all changes to the code must be documented

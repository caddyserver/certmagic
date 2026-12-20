# Choosing an issuer during a TLS handshake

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

## Different issuers for DNS names and IP addresses

Both configs can enable on-demand TLS. Give each its own issuer list and permission check, then route by `certmagic.SubjectIsIP(name)` instead of matching the service zone. You can use different issuer types for each list.

Clients connecting by IP often omit SNI. Replace the empty-SNI rejection above with an explicit policy for the listener. If the connection's local address represents the intended certificate IP, route an empty SNI to the IP config with `DefaultServerName` unset. CertMagic can then use the local IP. Behind a proxy or NAT, that address may be private or unrelated to the public endpoint. Only authorize IPs your application is configured to serve.

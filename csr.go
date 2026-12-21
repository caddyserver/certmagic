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
	"crypto/x509/pkix"
	"fmt"
)

// CSRCustomizer is an optional interface for issuers that need additional
// subject fields or extensions in a managed certificate request. CertMagic
// calls CustomizeCSR after any PreCheck and before Issue, both for initial
// issuance and renewal. An error skips this issuer and allows fallback.
//
// The name is the managed identifier after subject transformation. The
// customization must also work during background renewals without a TLS
// handshake. CertMagic retains control of the identifier and signing key.
type CSRCustomizer interface {
	CustomizeCSR(ctx context.Context, name string) (CSRConfig, error)
}

// CSRConfig describes issuer-specific additions to a certificate request.
type CSRConfig struct {
	// Subject sets the distinguished name. A descriptive CommonName does
	// not change the managed identifier or replace its subjectAltName.
	// ACME CAs usually treat CommonName as another requested name, so with
	// those it must be empty or the managed identifier.
	Subject pkix.Name

	// ExtraExtensions adds requested extensions. Each OID must be unique
	// and must not override a CertMagic extension, such as subjectAltName
	// or the TLS Feature extension when MustStaple is enabled.
	ExtraExtensions []pkix.Extension
}

// csrForIssuer keeps the original request for storage and issuer fallback.
func (cfg *Config) csrForIssuer(ctx context.Context, issuer Issuer, name string, key crypto.PrivateKey, original *x509.CertificateRequest) (*x509.CertificateRequest, error) {
	customizer, ok := issuer.(CSRCustomizer)
	if !ok {
		// HACK: ZeroSSL's API currently requires CommonName to be set, and requires it be
		// distinct from SANs. If this was a cert it would violate the BRs, but their certs
		// are compliant, so their CSR requirements just needlessly add friction, complexity,
		// and inefficiency for clients. CommonName has been deprecated for 25+ years.
		// CSRCustomizer preserves the SAN extension, so regenerate the CSR
		// to move the name into the CommonName when it fits.
		if issuer.IssuerKey() == zerosslIssuerKey {
			return cfg.generateCSR(key, []string{name}, true)
		}
		return original, nil
	}
	opts, err := customizer.CustomizeCSR(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("customizing CSR for %s: %w", issuer.IssuerKey(), err)
	}

	// Copy the signed request's extensions, including its encoded SAN and
	// Must-Staple, into a fresh template. Never reuse the original RawSubject.
	template := &x509.CertificateRequest{Subject: opts.Subject}
	template.ExtraExtensions = append(template.ExtraExtensions, original.Extensions...)
	for _, ext := range opts.ExtraExtensions {
		for _, existing := range template.ExtraExtensions {
			if ext.Id.Equal(existing.Id) {
				return nil, fmt.Errorf("duplicate CSR extension %s", ext.Id)
			}
		}
		template.ExtraExtensions = append(template.ExtraExtensions, ext)
	}
	return signCSR(template, key)
}

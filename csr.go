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
	"crypto/x509/pkix"
	"fmt"
	"slices"
)

// CSRCustomizer is an optional interface for issuers that need to change
// certificate requests, for example to add subject fields or extensions.
// It's called before Issue, both for initial issuance and renewals.
//
// CertMagic signs the request after that. It already has the managed name as
// SAN, and the Must-Staple extension if enabled, which must both be kept as
// they are, without adding other names. An error skips this issuer and allows
// fallback.
//
// ACME CAs usually treat the subject's CommonName as another requested name,
// so with those it must be empty or the managed name.
type CSRCustomizer interface {
	CustomizeCSR(ctx context.Context, csr *x509.CertificateRequest) error
}

// csrForIssuer returns the CSR to use for issuer, which is
// the original one if the issuer doesn't need a different one.
func (cfg *Config) csrForIssuer(ctx context.Context, issuer Issuer, name string, key crypto.PrivateKey, original *x509.CertificateRequest) (*x509.CertificateRequest, error) {
	customizer, ok := issuer.(CSRCustomizer)
	if !ok {
		// HACK: ZeroSSL's API currently requires CommonName to be set, and requires it be
		// distinct from SANs. If this was a cert it would violate the BRs, but their certs
		// are compliant, so their CSR requirements just needlessly add friction, complexity,
		// and inefficiency for clients. CommonName has been deprecated for 25+ years.
		if issuer.IssuerKey() == zerosslIssuerKey {
			return cfg.generateCSR(key, []string{name}, true)
		}
		return original, nil
	}
	template, err := cfg.csrTemplate([]string{name}, false)
	if err != nil {
		return nil, err
	}
	if err := customizer.CustomizeCSR(ctx, template); err != nil {
		return nil, fmt.Errorf("customizing CSR for %s: %w", issuer.IssuerKey(), err)
	}
	customized, err := signCSR(template, key)
	if err != nil {
		return nil, err
	}
	// Our own extensions are the managed name and Must-Staple, if enabled.
	// Check this before the CA issues a certificate that we can't use.
	for _, ours := range original.Extensions {
		if !slices.ContainsFunc(customized.Extensions, func(ext pkix.Extension) bool {
			return ext.Id.Equal(ours.Id) && bytes.Equal(ext.Value, ours.Value)
		}) {
			return nil, fmt.Errorf("customized CSR for %s changed or removed extension %s", issuer.IssuerKey(), ours.Id)
		}
	}
	return customized, nil
}

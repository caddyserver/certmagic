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
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"golang.org/x/crypto/ocsp"
)

// ErrNoOCSPServerSpecified indicates that OCSP information could not be
// stapled because the certificate does not specify an OCSP responder URL.
var ErrNoOCSPServerSpecified = errors.New("no OCSP server specified in certificate")

// stapleOCSP staples OCSP information to cert. It is a no-op when OCSP
// stapling is disabled, for Merkle Tree Certificates, or for short-lived
// certificates (< 7 days) that omit OCSP responders.
func stapleOCSP(ctx context.Context, ocspConfig OCSPConfig, storage Storage, cert *Certificate, pemBundle []byte, logger *slog.Logger) error {
	if ocspConfig.DisableStapling || cert.IsMTC() {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}

	if pemBundle == nil {
		bundle := new(bytes.Buffer)
		for _, derBytes := range cert.Certificate.Certificate {
			_ = pem.Encode(bundle, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
		}
		pemBundle = bundle.Bytes()
	}

	var ocspBytes []byte
	var ocspResp *ocsp.Response
	var ocspErr error
	var gotNewOCSP bool

	ocspStapleKey := StorageKeys.OCSPStaple(cert, pemBundle)
	if storage != nil {
		cachedOCSP, err := storage.Load(ctx, ocspStapleKey)
		if err == nil {
			resp, err := ocsp.ParseResponse(cachedOCSP, nil)
			if err == nil {
				if freshOCSP(resp) {
					ocspBytes = cachedOCSP
					ocspResp = resp
				}
			} else {
				if err := storage.Delete(ctx, ocspStapleKey); err != nil {
					logger.Warn("unable to delete invalid OCSP staple file",
						slog.String("storage_key", ocspStapleKey),
						slog.Any("error", err))
				}
			}
		}
	}

	if ocspResp == nil || len(ocspBytes) == 0 {
		ocspBytes, ocspResp, ocspErr = getOCSPForCert(ctx, ocspConfig, pemBundle)
		if ocspErr != nil {
			if cert.Lifetime() > 0 && cert.Lifetime() < 7*24*time.Hour {
				return nil
			}
			return fmt.Errorf("no OCSP stapling for %v: %w", cert.Names, ocspErr)
		}
		gotNewOCSP = true
	}

	if ocspResp.NextUpdate.After(expiresAt(cert.Leaf)) {
		return fmt.Errorf("invalid: OCSP response for %v valid after certificate expiration (%s)",
			cert.Names, expiresAt(cert.Leaf).Sub(ocspResp.NextUpdate))
	}

	cert.ocsp = ocspResp

	if ocspResp.Status == ocsp.Good {
		cert.Certificate.OCSPStaple = ocspBytes
		if gotNewOCSP && storage != nil {
			if err := storage.Store(ctx, ocspStapleKey, ocspBytes); err != nil {
				return fmt.Errorf("unable to write OCSP staple file for %v: %v", cert.Names, err)
			}
		}
	}

	return nil
}

func getOCSPForCert(ctx context.Context, ocspConfig OCSPConfig, bundle []byte) ([]byte, *ocsp.Response, error) {
	certificates, err := parseCertsFromPEMBundle(bundle)
	if err != nil {
		return nil, nil, err
	}

	issuedCert := certificates[0]
	if len(issuedCert.OCSPServer) == 0 {
		return nil, nil, ErrNoOCSPServerSpecified
	}

	respURL := issuedCert.OCSPServer[0]
	if len(ocspConfig.ResponderOverrides) > 0 {
		if override, ok := ocspConfig.ResponderOverrides[respURL]; ok {
			respURL = override
		}
	}
	if respURL == "" {
		return nil, nil, fmt.Errorf("override disables querying OCSP responder: %v", issuedCert.OCSPServer[0])
	}

	httpClient := ocspConfig.HTTPClient
	if httpClient == nil {
		if ocspConfig.HTTPProxy != nil {
			httpClient = &http.Client{
				Transport: &http.Transport{
					Proxy: ocspConfig.HTTPProxy,
				},
				Timeout: 30 * time.Second,
			}
		} else {
			httpClient = http.DefaultClient
		}
	}

	if len(certificates) == 1 {
		if len(issuedCert.IssuingCertificateURL) == 0 {
			return nil, nil, fmt.Errorf("no URL to issuing certificate")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, issuedCert.IssuingCertificateURL[0], nil)
		if err != nil {
			return nil, nil, fmt.Errorf("creating issuer certificate request: %v", err)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, nil, fmt.Errorf("getting issuer certificate: %v", err)
		}
		defer resp.Body.Close()

		issuerBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
		if err != nil {
			return nil, nil, fmt.Errorf("reading issuer certificate: %v", err)
		}

		issuerCert, err := x509.ParseCertificate(issuerBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing issuer certificate: %v", err)
		}
		certificates = append(certificates, issuerCert)
	}

	issuerCert := certificates[1]

	ocspReq, err := ocsp.CreateRequest(issuedCert, issuerCert, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("creating OCSP request: %v", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, respURL, bytes.NewReader(ocspReq))
	if err != nil {
		return nil, nil, fmt.Errorf("creating OCSP request: %v", err)
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("making OCSP request: %v", err)
	}
	defer resp.Body.Close()

	ocspResBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, nil, fmt.Errorf("reading OCSP response: %v", err)
	}

	ocspRes, err := ocsp.ParseResponse(ocspResBytes, issuerCert)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing OCSP response: %v", err)
	}

	if err := validateOCSPResponder(ocspRes, issuerCert); err != nil {
		return nil, nil, fmt.Errorf("OCSP responder authorization check failed: %v", err)
	}

	return ocspResBytes, ocspRes, nil
}

func freshOCSP(resp *ocsp.Response) bool {
	nextUpdate := resp.NextUpdate
	if resp.Certificate != nil && resp.Certificate.NotAfter.Before(nextUpdate) {
		nextUpdate = resp.Certificate.NotAfter
	}
	refreshTime := resp.ThisUpdate.Add(nextUpdate.Sub(resp.ThisUpdate) / 2)
	return time.Now().Before(refreshTime)
}

func validateOCSPResponder(ocspResp *ocsp.Response, issuerCert *x509.Certificate) error {
	respCert := ocspResp.Certificate
	if respCert == nil || respCert.Equal(issuerCert) {
		return nil
	}
	for _, eku := range respCert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageOCSPSigning {
			return nil
		}
	}
	return fmt.Errorf("OCSP responder certificate (subject: %s) is not the issuer and does not carry id-kp-OCSPSigning", respCert.Subject)
}

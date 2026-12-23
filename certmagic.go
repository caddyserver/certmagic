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

// Package certmagic automates the obtaining, renewal, and serving of TLS
// certificates, including post-quantum (ML-DSA) and Merkle Tree Certificates
// (MTC), ACME Renewal Information (ARI), HTTP->HTTPS redirects, and distributed
// cluster coordination.
//
// For quick one-line HTTPS servers, use [HTTPS], [TLS], or [Listen].
// For full control, construct a [Manager] with [New] using zero-value-sensible
// [Options], [Policy], and [ACMEIssuer] structs.
package certmagic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

const (
	// HTTPChallengePort is the standard port for the ACME HTTP-01 challenge.
	HTTPChallengePort = 80

	// TLSALPNChallengePort is the standard port for the ACME TLS-ALPN-01 challenge.
	TLSALPNChallengePort = 443
)

// HTTPS serves mux over HTTPS for domainNames on ports 80 and 443, redirecting
// HTTP requests to HTTPS and automatically managing certificates via a local
// [Manager]. Canceling ctx gracefully shuts down the servers and releases locks.
//
// Calling this function signifies agreement to the CA's terms of service.
func HTTPS(ctx context.Context, domainNames []string, mux http.Handler) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if mux == nil {
		mux = http.DefaultServeMux
	}

	mgr, err := New(Options{
		Policy: Policy{
			Issuers: []Issuer{
				&ACMEIssuer{
					Account: ACMEAccountConfig{Agreed: true},
				},
			},
		},
	})
	if err != nil {
		return err
	}
	defer mgr.Close(context.Background())

	if err := mgr.Manage(ctx, domainNames); err != nil {
		return err
	}

	httpLn, err := net.Listen("tcp", fmt.Sprintf(":%d", HTTPChallengePort))
	if err != nil {
		return err
	}
	defer httpLn.Close()

	tlsConfig := mgr.TLSConfig()
	tlsConfig.NextProtos = append([]string{"h2", "http/1.1"}, tlsConfig.NextProtos...)

	httpsLn, err := tls.Listen("tcp", fmt.Sprintf(":%d", TLSALPNChallengePort), tlsConfig)
	if err != nil {
		return err
	}
	defer httpsLn.Close()

	httpServer := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       5 * time.Second,
		Handler:           mgr.HTTPChallengeHandler(http.HandlerFunc(httpRedirectHandler)),
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	httpsServer := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       5 * time.Minute,
		Handler:           mux,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		_ = httpsServer.Shutdown(shutdownCtx)
	}()

	slog.Default().Info("serving HTTP->HTTPS",
		slog.Any("domains", domainNames),
		slog.String("http_addr", httpLn.Addr().String()),
		slog.String("https_addr", httpsLn.Addr().String()))

	go func() {
		if err := httpServer.Serve(httpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Default().Error("HTTP redirect server stopped", slog.Any("error", err))
		}
	}()

	err = httpsServer.Serve(httpsLn)
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func httpRedirectHandler(w http.ResponseWriter, r *http.Request) {
	toURL := "https://" + hostOnly(r.Host) + r.URL.RequestURI()
	w.Header().Set("Connection", "close")
	http.Redirect(w, r, toURL, http.StatusMovedPermanently)
}

// TLS obtains and manages certificates for domainNames using a local [Manager]
// and returns a ready-to-use *tls.Config. Because this function does not start
// an HTTP server, the HTTP-01 challenge is disabled. Canceling ctx stops the
// underlying Manager and releases its locks.
//
// Calling this function signifies agreement to the CA's terms of service.
func TLS(ctx context.Context, domainNames []string) (*tls.Config, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mgr, err := New(Options{
		Policy: Policy{
			Issuers: []Issuer{
				&ACMEIssuer{
					Account:    ACMEAccountConfig{Agreed: true},
					Challenges: ACMEChallengeConfig{DisableHTTP: true},
				},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	if err := mgr.Manage(ctx, domainNames); err != nil {
		_ = mgr.Close(context.Background())
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = mgr.Close(context.Background())
	}()
	return mgr.TLSConfig(), nil
}

// Listen manages certificates for domainNames and returns a TLS listener on
// port 443. Canceling ctx stops background maintenance and releases locks.
//
// Calling this function signifies agreement to the CA's terms of service.
func Listen(ctx context.Context, domainNames []string) (net.Listener, error) {
	tlsCfg, err := TLS(ctx, domainNames)
	if err != nil {
		return nil, err
	}
	return tls.Listen("tcp", fmt.Sprintf(":%d", TLSALPNChallengePort), tlsCfg)
}

const stackTraceBufferSize = 1024 * 128

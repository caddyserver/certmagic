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
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/certmagic/internal/filedescriptor"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

// Challenge is an ACME challenge optionally paired with pre-computed solver
// data (such as a TLS-ALPN-01 certificate).
type Challenge struct {
	acme.Challenge
	data             any
	tlsALPNKeySource KeyGenerator
}

// Data returns optional solver-attached data (e.g., *tls.Certificate).
func (c Challenge) Data() any { return c.data }

// WithData returns a copy of c with solver data attached.
func (c Challenge) WithData(data any) Challenge {
	c.data = data
	return c
}

// ChallengeRegistry stores active in-process challenges and reference-counted
// standalone challenge listeners without relying on package globals.
//
// Pass the same *ChallengeRegistry to multiple [Manager] instances in one
// process (for example, Caddy's TLS app and admin server) so a single port
// 80/443 listener can answer challenges initiated by any of them.
type ChallengeRegistry struct {
	mu     sync.Mutex
	active map[string]Challenge

	solversMu sync.Mutex
	solvers   map[string]*solverInfo
}

// NewChallengeRegistry creates an empty, isolated [ChallengeRegistry].
func NewChallengeRegistry() *ChallengeRegistry {
	return &ChallengeRegistry{
		active:  make(map[string]Challenge),
		solvers: make(map[string]*solverInfo),
	}
}

// Get returns the active challenge registered for identifier, if any.
func (r *ChallengeRegistry) Get(identifier string) (Challenge, bool) {
	if r == nil {
		return Challenge{}, false
	}
	identifier = hostOnly(identifier)
	r.mu.Lock()
	chal, ok := r.active[identifier]
	r.mu.Unlock()
	return chal, ok
}

// Set registers an active challenge for identifier.
func (r *ChallengeRegistry) Set(identifier string, chal Challenge) {
	if r == nil {
		return
	}
	identifier = hostOnly(identifier)
	r.mu.Lock()
	if r.active == nil {
		r.active = make(map[string]Challenge)
	}
	r.active[identifier] = chal
	r.mu.Unlock()
}

// SetData attaches solver data to an already-registered challenge.
func (r *ChallengeRegistry) SetData(identifier string, data any) {
	if r == nil {
		return
	}
	identifier = hostOnly(identifier)
	r.mu.Lock()
	if r.active == nil {
		r.active = make(map[string]Challenge)
	}
	chal := r.active[identifier]
	chal.data = data
	r.active[identifier] = chal
	r.mu.Unlock()
}

// Delete removes the active challenge for identifier.
func (r *ChallengeRegistry) Delete(identifier string) {
	if r == nil {
		return
	}
	identifier = hostOnly(identifier)
	r.mu.Lock()
	delete(r.active, identifier)
	r.mu.Unlock()
}

func (r *ChallengeRegistry) getSolverInfo(address string) *solverInfo {
	if r.solvers == nil {
		r.solvers = make(map[string]*solverInfo)
	}
	si, ok := r.solvers[address]
	if !ok {
		si = &solverInfo{done: make(chan struct{})}
		r.solvers[address] = si
	}
	return si
}

// StartChallengeHTTPServer acquires a reference-counted temporary HTTP server
// on addr if nothing is already listening there, serving handler until the
// returned stop function is called. Intended for issuer subpackages such as
// certmagic/zerossl.
func StartChallengeHTTPServer(ctx context.Context, registry *ChallengeRegistry, addr string, handler http.Handler, logger *slog.Logger) (func() error, error) {
	if registry == nil {
		registry = NewChallengeRegistry()
	}
	s := &httpSolver{
		registry: registry,
		handler:  handler,
		address:  addr,
		logger:   logger,
	}
	if err := s.Present(ctx, acme.Challenge{}); err != nil {
		return nil, err
	}
	return func() error {
		return s.CleanUp(ctx, acme.Challenge{})
	}, nil
}

// ChallengeTokenKey returns the storage key used for distributed HTTP/TLS-ALPN
// challenge tokens under issuerPrefix for identifier.
func ChallengeTokenKey(issuerPrefix, identifier string) string {
	return path.Join(issuerPrefix, "challenge_tokens", StorageKeys.Safe(identifier)+".json")
}

// StoreChallengeToken persists challenge data in storage for distributed solving.
func StoreChallengeToken(ctx context.Context, storage Storage, issuerPrefix, identifier string, chal acme.Challenge) error {
	infoBytes, err := json.Marshal(chal)
	if err != nil {
		return err
	}
	return storage.Store(ctx, ChallengeTokenKey(issuerPrefix, identifier), infoBytes)
}

// LoadChallengeToken loads distributed challenge data from storage.
func LoadChallengeToken(ctx context.Context, storage Storage, issuerPrefix, identifier string) (acme.Challenge, error) {
	key := ChallengeTokenKey(issuerPrefix, identifier)
	data, err := storage.Load(ctx, key)
	if err != nil {
		return acme.Challenge{}, err
	}
	if len(data) == 0 {
		return acme.Challenge{}, fmt.Errorf("decoding challenge token file %s: empty data", key)
	}
	var chal acme.Challenge
	if err := json.Unmarshal(data, &chal); err != nil {
		return acme.Challenge{}, fmt.Errorf("decoding challenge token file %s: %w", key, err)
	}
	return chal, nil
}

// DeleteChallengeToken deletes distributed challenge data from storage.
func DeleteChallengeToken(ctx context.Context, storage Storage, issuerPrefix, identifier string) error {
	return storage.Delete(ctx, ChallengeTokenKey(issuerPrefix, identifier))
}

func jsonUnmarshalChallenge(data []byte, out *acme.Challenge) error {
	return json.Unmarshal(data, out)
}

// LooksLikeHTTPChallenge returns true if r looks like an ACME HTTP-01 request.
func LooksLikeHTTPChallenge(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.HasPrefix(r.URL.Path, acmeHTTPChallengeBasePath)
}

// SolveHTTPChallenge answers an ACME HTTP-01 challenge request if it matches
// challenge. Returns true if the response was written.
func SolveHTTPChallenge(logger *slog.Logger, w http.ResponseWriter, r *http.Request, challenge acme.Challenge) bool {
	return solveHTTPChallenge(logger, w, r, challenge, false)
}

func solveHTTPChallenge(logger *slog.Logger, w http.ResponseWriter, r *http.Request, challenge acme.Challenge, distributed bool) bool {
	if logger == nil {
		logger = slog.Default()
	}
	challengeReqPath := challenge.HTTP01ResourcePath()
	if r.URL.Path == challengeReqPath &&
		strings.EqualFold(hostOnly(r.Host), challenge.Identifier.Value) &&
		r.Method == http.MethodGet {
		w.Header().Add("Content-Type", "text/plain")
		_, _ = w.Write([]byte(challenge.KeyAuthorization))
		r.Close = true
		logger.Info("served key authentication",
			slog.String("identifier", challenge.Identifier.Value),
			slog.String("challenge_type", "http-01"),
			slog.String("remote", r.RemoteAddr),
			slog.Bool("distributed", distributed))
		return true
	}
	return false
}

func allBase64URL(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

const acmeHTTPChallengeBasePath = "/.well-known/acme-challenge"

// --- ACME account context propagation (for dns-persist-01 solvers) ---

type acmeAccountCtxKey struct{}

func withACMEAccount(ctx context.Context, acct acme.Account) context.Context {
	return context.WithValue(ctx, acmeAccountCtxKey{}, acct)
}

// ACMEAccountFromContext returns the active ACME account attached to ctx during
// challenge solving (used by solvers like dns.DNSPersist01Solver).
func ACMEAccountFromContext(ctx context.Context) (acme.Account, bool) {
	if ctx == nil {
		return acme.Account{}, false
	}
	acct, ok := ctx.Value(acmeAccountCtxKey{}).(acme.Account)
	return acct, ok
}

// --- Built-in HTTP-01, TLS-ALPN-01, and distributed solvers ---

type httpSolver struct {
	registry *ChallengeRegistry
	closed   int32
	handler  http.Handler
	address  string
	logger   *slog.Logger
}

func (s *httpSolver) Present(ctx context.Context, _ acme.Challenge) error {
	s.registry.solversMu.Lock()
	defer s.registry.solversMu.Unlock()

	si := s.registry.getSolverInfo(s.address)
	si.count++
	if si.listener != nil {
		return nil
	}

	ln, err := robustTryListen(s.address, s.logger)
	if ln == nil {
		return err
	}

	si.listener = ln
	go s.serve(ctx, si)
	return nil
}

func (s *httpSolver) serve(ctx context.Context, si *solverInfo) {
	logger := s.logger
	if logger == nil {
		logger = slog.Default()
	}
	defer func() {
		if err := recover(); err != nil {
			buf := make([]byte, stackTraceBufferSize)
			buf = buf[:runtime.Stack(buf, false)]
			logger.Error("panic in http challenge solver", slog.Any("panic", err), slog.String("stack", string(buf)))
		}
	}()
	defer close(si.done)
	httpServer := &http.Server{
		Handler:     s.handler,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	httpServer.SetKeepAlivesEnabled(false)
	if err := httpServer.Serve(si.listener); err != nil && atomic.LoadInt32(&s.closed) != 1 {
		logger.Error("key auth HTTP server stopped", slog.Any("error", err))
	}
}

func (s *httpSolver) CleanUp(_ context.Context, _ acme.Challenge) error {
	s.registry.solversMu.Lock()
	defer s.registry.solversMu.Unlock()
	si := s.registry.getSolverInfo(s.address)
	si.count--
	if si.count <= 0 {
		atomic.StoreInt32(&s.closed, 1)
		if si.listener != nil {
			_ = si.listener.Close()
			<-si.done
		}
		delete(s.registry.solvers, s.address)
	}
	return nil
}

type tlsALPNSolver struct {
	registry  *ChallengeRegistry
	tlsConfig func() *tls.Config
	address   string
	keySource KeyGenerator
	logger    *slog.Logger
}

func makeTLSALPNChallengeCert(chal acme.Challenge, keySource KeyGenerator) (*tls.Certificate, error) {
	if keySource == nil {
		return acmez.TLSALPN01ChallengeCert(chal)
	}
	key, err := keySource.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generating TLS-ALPN challenge key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("generated TLS-ALPN challenge key %T does not implement crypto.Signer", key)
	}
	return acmez.TLSALPN01ChallengeCertWithSigner(chal, signer)
}

func (s *tlsALPNSolver) Present(_ context.Context, chal acme.Challenge) error {
	cert, err := makeTLSALPNChallengeCert(chal, s.keySource)
	if err != nil {
		return err
	}

	s.registry.SetData(challengeKey(chal), cert)

	s.registry.solversMu.Lock()
	defer s.registry.solversMu.Unlock()

	si := s.registry.getSolverInfo(s.address)
	si.count++
	if si.listener != nil {
		return nil
	}

	ln, err := robustTryListen(s.address, s.logger)
	if ln == nil {
		return err
	}

	var tlsCfg *tls.Config
	if s.tlsConfig != nil {
		tlsCfg = s.tlsConfig()
	} else {
		tlsCfg = &tls.Config{
			NextProtos: []string{acmez.ACMETLS1Protocol},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if c, ok := s.registry.Get(hello.ServerName); ok && c.data != nil {
					if tc, ok := c.data.(*tls.Certificate); ok {
						return tc, nil
					}
				}
				return nil, errNoACMEChallengeInfo
			},
		}
	}

	si.listener = tls.NewListener(ln, tlsCfg)
	logger := s.logger
	if logger == nil {
		logger = slog.Default()
	}

	go func() {
		defer func() {
			if err := recover(); err != nil {
				buf := make([]byte, stackTraceBufferSize)
				buf = buf[:runtime.Stack(buf, false)]
				logger.Error("panic in tls-alpn solver", slog.Any("panic", err), slog.String("stack", string(buf)))
			}
		}()
		defer close(si.done)
		for {
			conn, err := si.listener.Accept()
			if err != nil {
				if atomic.LoadInt32(&si.closed) == 1 {
					return
				}
				logger.Error("TLS-ALPN challenge server accept error", slog.Any("error", err))
				continue
			}
			go s.handleConn(conn, logger)
		}
	}()

	return nil
}

func (*tlsALPNSolver) handleConn(conn net.Conn, logger *slog.Logger) {
	defer func() {
		if err := recover(); err != nil {
			buf := make([]byte, stackTraceBufferSize)
			buf = buf[:runtime.Stack(buf, false)]
			logger.Error("panic in tls-alpn connection handler", slog.Any("panic", err), slog.String("stack", string(buf)))
		}
	}()
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		logger.Debug("TLS-ALPN challenge handshake error", slog.Any("error", err))
	}
}

func (s *tlsALPNSolver) CleanUp(_ context.Context, _ acme.Challenge) error {
	s.registry.solversMu.Lock()
	defer s.registry.solversMu.Unlock()
	si := s.registry.getSolverInfo(s.address)
	si.count--
	if si.count <= 0 {
		atomic.StoreInt32(&si.closed, 1)
		if si.listener != nil {
			_ = si.listener.Close()
			<-si.done
		}
		delete(s.registry.solvers, s.address)
	}
	return nil
}

type distributedSolver struct {
	storage                Storage
	storageKeyIssuerPrefix string
	solver                 acmez.Solver
}

func (dhs distributedSolver) Present(ctx context.Context, chal acme.Challenge) error {
	if err := StoreChallengeToken(ctx, dhs.storage, dhs.storageKeyIssuerPrefix, challengeKey(chal), chal); err != nil {
		return err
	}
	if err := dhs.solver.Present(ctx, chal); err != nil {
		return fmt.Errorf("presenting with embedded solver: %w", err)
	}
	return nil
}

func (dhs distributedSolver) Wait(ctx context.Context, challenge acme.Challenge) error {
	if waiter, ok := dhs.solver.(acmez.Waiter); ok {
		return waiter.Wait(ctx, challenge)
	}
	return nil
}

func (dhs distributedSolver) Payload(ctx context.Context, challenge acme.Challenge) (any, error) {
	if payloader, ok := dhs.solver.(acmez.Payloader); ok {
		return payloader.Payload(ctx, challenge)
	}
	return nil, nil
}

func (dhs distributedSolver) CleanUp(ctx context.Context, chal acme.Challenge) error {
	if err := DeleteChallengeToken(ctx, dhs.storage, dhs.storageKeyIssuerPrefix, challengeKey(chal)); err != nil {
		return err
	}
	if err := dhs.solver.CleanUp(ctx, chal); err != nil {
		return fmt.Errorf("cleaning up embedded solver: %w", err)
	}
	return nil
}

func (dhs distributedSolver) challengeTokensKey(domain string) string {
	return ChallengeTokenKey(dhs.storageKeyIssuerPrefix, domain)
}

type solverInfo struct {
	closed   int32
	count    int
	listener net.Listener
	done     chan struct{}
}

func robustTryListen(addr string, logger *slog.Logger) (net.Listener, error) {
	if logger == nil {
		logger = slog.Default()
	}
	var listenErr error
	for i := range 2 {
		if i > 0 {
			time.Sleep(100 * time.Millisecond)
		}
		var ln net.Listener
		fd, err := strconv.ParseUint(strings.Split(strings.TrimPrefix(addr, "fd/"), ":")[0], 0, strconv.IntSize)
		if err == nil {
			dupFD, dupErr := filedescriptor.Dup(int(fd))
			if dupErr != nil {
				listenErr = dupErr
				continue
			}
			file := os.NewFile(uintptr(dupFD), addr)
			ln, listenErr = net.FileListener(file)
			_ = file.Close()
			if listenErr != nil {
				continue
			}
			if ln.Addr().Network() != "tcp" {
				_ = ln.Close()
				return nil, fmt.Errorf("file descriptor %d is not a TCP socket", fd)
			}
			return ln, nil
		}

		ln, listenErr = net.Listen("tcp", addr)
		if listenErr == nil {
			return ln, nil
		}
		if dialTCPSocket(addr) == nil {
			return nil, nil
		}
		if strings.Contains(listenErr.Error(), "address already in use") ||
			strings.Contains(listenErr.Error(), "one usage of each socket address") {
			logger.Warn("port conflict starting challenge listener; assuming existing listener handles challenges",
				slog.String("address", addr),
				slog.Any("error", listenErr))
			return nil, nil
		}
	}
	return nil, fmt.Errorf("could not start listener for challenge server at %s: %w", addr, listenErr)
}

func dialTCPSocket(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

// challengeKey returns the registry/storage lookup key for chal.
// Per RFC 8738 §6, TLS-ALPN-01 for IP identifiers uses the reverse DNS name
// (without trailing dot) in SNI.
func challengeKey(chal acme.Challenge) string {
	if chal.Type == acme.ChallengeTypeTLSALPN01 && chal.Identifier.Type == "ip" {
		if reversed, err := reverseIPAddr(chal.Identifier.Value); err == nil {
			return reversed
		}
	}
	return chal.Identifier.Value
}

// reverseIPAddr converts an IPv4 or IPv6 address to its reverse DNS name
// (without trailing dot) per RFC 1035 / RFC 3596 / RFC 8738, using only stdlib.
func reverseIPAddr(ipStr string) (string, error) {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return "", err
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0]), nil
	}
	b := addr.As16()
	const hexDigits = "0123456789abcdef"
	var sb strings.Builder
	sb.Grow(64 + len("ip6.arpa"))
	for i := len(b) - 1; i >= 0; i-- {
		sb.WriteByte(hexDigits[b[i]&0x0f])
		sb.WriteByte('.')
		sb.WriteByte(hexDigits[b[i]>>4])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa")
	return sb.String(), nil
}

// solverWrapper registers active challenges in registry, propagates the ACME
// account via context (for dns-persist-01), and forwards acmez.Waiter and
// acmez.Payloader.
type solverWrapper struct {
	solver    acmez.Solver
	registry  *ChallengeRegistry
	account   acme.Account
	keySource KeyGenerator
}

func (sw solverWrapper) Present(ctx context.Context, chal acme.Challenge) error {
	if sw.registry != nil {
		sw.registry.Set(challengeKey(chal), Challenge{
			Challenge:        chal,
			tlsALPNKeySource: sw.keySource,
		})
	}
	return sw.solver.Present(withACMEAccount(ctx, sw.account), chal)
}

func (sw solverWrapper) Wait(ctx context.Context, chal acme.Challenge) error {
	if waiter, ok := sw.solver.(acmez.Waiter); ok {
		return waiter.Wait(withACMEAccount(ctx, sw.account), chal)
	}
	return nil
}

func (sw solverWrapper) Payload(ctx context.Context, chal acme.Challenge) (any, error) {
	if payloader, ok := sw.solver.(acmez.Payloader); ok {
		return payloader.Payload(withACMEAccount(ctx, sw.account), chal)
	}
	return nil, nil
}

func (sw solverWrapper) CleanUp(ctx context.Context, chal acme.Challenge) error {
	if sw.registry != nil {
		sw.registry.Delete(challengeKey(chal))
	}
	return sw.solver.CleanUp(withACMEAccount(context.WithoutCancel(ctx), sw.account), chal)
}

var (
	_ acmez.Solver    = (*solverWrapper)(nil)
	_ acmez.Waiter    = (*solverWrapper)(nil)
	_ acmez.Payloader = (*solverWrapper)(nil)
	_ acmez.Waiter    = (*distributedSolver)(nil)
	_ acmez.Payloader = (*distributedSolver)(nil)
)

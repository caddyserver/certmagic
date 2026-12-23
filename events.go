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
	"net"
	"time"
)

// EventKind identifies a CertMagic lifecycle event.
type EventKind string

const (
	EventTLSGetCertificate   EventKind = "tls_get_certificate"
	EventCertObtaining       EventKind = "cert_obtaining"
	EventCertObtained        EventKind = "cert_obtained"
	EventCertFailed          EventKind = "cert_failed"
	EventCachedManagedCert   EventKind = "cached_managed_cert"
	EventCachedUnmanagedCert EventKind = "cached_unmanaged_cert"
	EventCertOCSPRevoked     EventKind = "cert_ocsp_revoked"
	EventAlternateFetched    EventKind = "alternate_fetched"
)

// EventHandler is invoked synchronously when CertMagic emits a lifecycle event.
// Implementations must return quickly and honor context cancellation.
//
// Returning an error advises the emitter to abort an upcoming operation (such
// as EventTLSGetCertificate or EventCertObtaining). Events that have already
// happened ignore returned errors.
type EventHandler func(ctx context.Context, event Event) error

// Event carries strongly-typed details for a CertMagic lifecycle event.
// Only fields relevant to Event.Kind are populated.
type Event struct {
	Kind EventKind

	// Subject / SAN information.
	Identifier  string
	Identifiers []string
	SpecID      string

	// Issuer information.
	Issuer  string
	Issuers []string

	// Operation flags and timing.
	Renewal     bool
	Forced      bool
	Replacement bool
	Remaining   time.Duration

	// Storage asset paths (populated on EventCertObtained).
	StoragePath     string
	PrivateKeyPath  string
	CertificatePath string
	MetadataPath    string
	CSRPEM          []byte

	// Alternate chain information (populated on EventAlternateFetched).
	AlternateURL  string
	TrustAnchorID []byte

	// TLS handshake info (populated on EventTLSGetCertificate).
	ClientHello *SerializableClientHello

	// Certificate and revocation info (populated on EventCertOCSPRevoked).
	Certificate      *Certificate
	RevocationReason int
	RevokedAt        time.Time

	// Error (populated on EventCertFailed).
	Error error
}

// SerializableClientHello holds the JSON-serializable fields of a
// tls.ClientHelloInfo, avoiding the unserializable net.Conn field.
type SerializableClientHello struct {
	CipherSuites      []uint16
	ServerName        string
	SupportedCurves   []tls.CurveID
	SupportedPoints   []uint8
	SignatureSchemes  []tls.SignatureScheme
	SupportedProtos   []string
	SupportedVersions []uint16

	RemoteAddr, LocalAddr net.Addr
	conn                  net.Conn
}

// clientHelloWithoutConn snapshots hello into a SerializableClientHello.
func clientHelloWithoutConn(hello *tls.ClientHelloInfo) SerializableClientHello {
	if hello == nil {
		return SerializableClientHello{}
	}
	var remote, local net.Addr
	if hello.Conn != nil {
		remote = hello.Conn.RemoteAddr()
		local = hello.Conn.LocalAddr()
	}
	return SerializableClientHello{
		CipherSuites:      hello.CipherSuites,
		ServerName:        hello.ServerName,
		SupportedCurves:   hello.SupportedCurves,
		SupportedPoints:   hello.SupportedPoints,
		SignatureSchemes:  hello.SignatureSchemes,
		SupportedProtos:   hello.SupportedProtos,
		SupportedVersions: hello.SupportedVersions,
		RemoteAddr:        remote,
		LocalAddr:         local,
		conn:              hello.Conn,
	}
}

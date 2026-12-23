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

// Package dns provides DNS-based ACME challenge solvers (dns-01 and
// dns-persist-01) and DNS propagation utilities powered by libdns.
package dns

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
	miekgdns "github.com/miekg/dns"
)

// DNSProvider defines the libdns operations required for DNS-based validation.
type DNSProvider interface {
	libdns.RecordAppender
	libdns.RecordDeleter
}

// ZoneRecord pairs a DNS zone with a created libdns record.
type ZoneRecord struct {
	Zone   string
	Record libdns.Record
}

// DNSManager wraps a libdns [DNSProvider] with zone discovery, record creation,
// authoritative propagation checks, and cleanup.
type DNSManager struct {
	// DNSProvider interacts with the DNS provider API (REQUIRED).
	DNSProvider DNSProvider

	// TTL is the TTL for temporary challenge records.
	TTL time.Duration

	// PropagationDelay pauses before beginning propagation checks.
	PropagationDelay time.Duration

	// PropagationTimeout bounds propagation waiting. Set to -1 to skip checks.
	// Zero defaults to 2 minutes.
	PropagationTimeout time.Duration

	// Resolvers specifies custom DNS resolvers for zone lookup and propagation.
	Resolvers []string

	// OverrideDomain delegates DNS-01 TXT records to a different domain name.
	OverrideDomain string

	// Logger is an optional structured logger (defaults to slog.New(slog.DiscardHandler)).
	Logger *slog.Logger

	records   map[string][]dnsPresentMemory
	recordsMu sync.Mutex
}

// CreateRecord discovers the authoritative zone for dnsName and appends a DNS
// record of recordType and recordValue.
func (m *DNSManager) CreateRecord(ctx context.Context, dnsName, recordType, recordValue string) (ZoneRecord, error) {
	logger := m.logger()

	zone, err := FindZoneByFQDN(ctx, logger, dnsName, RecursiveNameservers(m.Resolvers))
	if err != nil {
		return ZoneRecord{}, fmt.Errorf("could not determine zone for domain %q: %w", dnsName, err)
	}

	rr := libdns.RR{
		Type: recordType,
		Name: libdns.RelativeName(dnsName+".", zone),
		Data: recordValue,
		TTL:  m.TTL,
	}

	logger.Debug("creating DNS record",
		slog.String("dns_name", dnsName),
		slog.String("zone", zone),
		slog.String("record_name", rr.Name),
		slog.String("record_type", rr.Type),
		slog.String("record_data", rr.Data),
		slog.Duration("record_ttl", rr.TTL))

	results, err := m.DNSProvider.AppendRecords(ctx, zone, []libdns.Record{rr})
	if err != nil {
		return ZoneRecord{}, fmt.Errorf("adding record for zone %q: %w", zone, err)
	}
	if len(results) != 1 {
		return ZoneRecord{}, fmt.Errorf("expected one record, got %d: %v", len(results), results)
	}

	return ZoneRecord{Zone: zone, Record: results[0]}, nil
}

// Wait blocks until zrec propagates to authoritative nameservers (or configured
// Resolvers), or until PropagationTimeout / ctx expires.
func (m *DNSManager) Wait(ctx context.Context, zrec ZoneRecord) error {
	logger := m.logger()

	if m.PropagationDelay > 0 {
		timer := time.NewTimer(m.PropagationDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}

	if m.PropagationTimeout == -1 {
		return nil
	}

	timeout := m.PropagationTimeout
	if timeout == 0 {
		timeout = defaultDNSPropagationTimeout
	}
	const interval = 2 * time.Second

	checkAuthoritativeServers := len(m.Resolvers) == 0
	resolvers := RecursiveNameservers(m.Resolvers)

	rr := zrec.Record.RR()
	recType := miekgdns.TypeTXT
	if rr.Type == "CNAME" {
		recType = miekgdns.TypeCNAME
	}

	absName := libdns.AbsoluteName(rr.Name, zrec.Zone)

	var err error
	start := time.Now()
	for time.Since(start) < timeout {
		timer := time.NewTimer(interval)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}

		logger.Debug("checking DNS propagation",
			slog.String("fqdn", absName),
			slog.String("record_type", rr.Type),
			slog.String("expected_data", rr.Data),
			slog.Any("resolvers", resolvers))

		var ready bool
		ready, err = checkDNSPropagation(ctx, logger, absName, recType, rr.Data, checkAuthoritativeServers, resolvers)
		if err != nil {
			return fmt.Errorf("checking DNS propagation of %q (relative=%s zone=%s resolvers=%v): %w", absName, rr.Name, zrec.Zone, resolvers, err)
		}
		if ready {
			return nil
		}
	}

	return fmt.Errorf("timed out waiting for record to fully propagate; last error: %v", err)
}

// CleanUpRecord deletes a previously created DNS record using a fresh timeout
// context so cancellation of the outer challenge does not leave stale records.
func (m *DNSManager) CleanUpRecord(_ context.Context, zrec ZoneRecord) error {
	logger := m.logger()

	timeout := m.PropagationTimeout
	if timeout <= 0 {
		timeout = defaultDNSPropagationTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	rr := zrec.Record.RR()
	logger.Debug("deleting DNS record",
		slog.String("zone", zrec.Zone),
		slog.String("record_name", rr.Name),
		slog.String("record_type", rr.Type),
		slog.String("record_data", rr.Data))

	_, err := m.DNSProvider.DeleteRecords(ctx, zrec.Zone, []libdns.Record{zrec.Record})
	if err != nil {
		return fmt.Errorf("deleting temporary record for zone %q (%v): %w", zrec.Zone, zrec.Record, err)
	}
	return nil
}

func (m *DNSManager) logger() *slog.Logger {
	if m.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return m.Logger.With(slog.String("component", "dns_manager"))
}

const defaultDNSPropagationTimeout = 2 * time.Minute

type dnsPresentMemory struct {
	dnsName string
	zoneRec ZoneRecord
}

func (m *DNSManager) saveDNSPresentMemory(mem dnsPresentMemory) {
	m.recordsMu.Lock()
	if m.records == nil {
		m.records = make(map[string][]dnsPresentMemory)
	}
	m.records[mem.dnsName] = append(m.records[mem.dnsName], mem)
	m.recordsMu.Unlock()
}

func (m *DNSManager) getDNSPresentMemory(dnsName, recType, value string) (dnsPresentMemory, error) {
	m.recordsMu.Lock()
	defer m.recordsMu.Unlock()

	for _, mem := range m.records[dnsName] {
		rr := mem.zoneRec.Record.RR()
		if rr.Type == recType && rr.Data == value {
			return mem, nil
		}
	}
	return dnsPresentMemory{}, fmt.Errorf("no memory of presenting a DNS record for %q", dnsName)
}

func (m *DNSManager) deleteDNSPresentMemory(dnsName, value string) {
	m.recordsMu.Lock()
	defer m.recordsMu.Unlock()

	for i, mem := range m.records[dnsName] {
		if mem.zoneRec.Record.RR().Data == value {
			m.records[dnsName] = append(m.records[dnsName][:i], m.records[dnsName][i+1:]...)
			return
		}
	}
}

// DNS01Solver solves ACME dns-01 challenges using a libdns provider.
type DNS01Solver struct {
	DNSManager
}

func (s *DNS01Solver) Present(ctx context.Context, challenge acme.Challenge) error {
	dnsName := challenge.DNS01TXTRecordName()
	if s.OverrideDomain != "" {
		dnsName = s.OverrideDomain
	}
	keyAuth := challenge.DNS01KeyAuthorization()

	zrec, err := s.DNSManager.CreateRecord(ctx, dnsName, "TXT", keyAuth)
	if err != nil {
		return err
	}
	s.saveDNSPresentMemory(dnsPresentMemory{dnsName: dnsName, zoneRec: zrec})
	return nil
}

func (s *DNS01Solver) Wait(ctx context.Context, challenge acme.Challenge) error {
	dnsName := challenge.DNS01TXTRecordName()
	if s.OverrideDomain != "" {
		dnsName = s.OverrideDomain
	}
	keyAuth := challenge.DNS01KeyAuthorization()

	memory, err := s.getDNSPresentMemory(dnsName, "TXT", keyAuth)
	if err != nil {
		return err
	}
	return s.DNSManager.Wait(ctx, memory.zoneRec)
}

func (s *DNS01Solver) CleanUp(ctx context.Context, challenge acme.Challenge) error {
	dnsName := challenge.DNS01TXTRecordName()
	if s.OverrideDomain != "" {
		dnsName = s.OverrideDomain
	}
	keyAuth := challenge.DNS01KeyAuthorization()

	defer s.deleteDNSPresentMemory(dnsName, keyAuth)
	memory, err := s.getDNSPresentMemory(dnsName, "TXT", keyAuth)
	if err != nil {
		return err
	}
	return s.DNSManager.CleanUpRecord(ctx, memory.zoneRec)
}

var (
	_ acmez.Solver = (*DNS01Solver)(nil)
	_ acmez.Waiter = (*DNS01Solver)(nil)
)

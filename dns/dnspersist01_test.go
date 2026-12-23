package dns

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3/acme"
	miekgdns "github.com/miekg/dns"
)

type recordingDNSProvider struct {
	mu       sync.Mutex
	appended []ZoneRecord
	deleted  []ZoneRecord
}

func (p *recordingDNSProvider) AppendRecords(_ context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range records {
		p.appended = append(p.appended, ZoneRecord{Zone: zone, Record: r})
	}
	return records, nil
}

func (p *recordingDNSProvider) DeleteRecords(_ context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range records {
		p.deleted = append(p.deleted, ZoneRecord{Zone: zone, Record: r})
	}
	return records, nil
}

func TestDNSManagerCleanUpRecordPreservesProviderData(t *testing.T) {
	provider := &recordingDNSProvider{}
	manager := DNSManager{
		DNSProvider:        provider,
		PropagationTimeout: time.Second,
	}

	orig := libdns.TXT{
		Name:         "_acme-challenge",
		Text:         "token",
		TTL:          time.Minute,
		ProviderData: map[string]string{"id": "123"},
	}
	if err := manager.CleanUpRecord(t.Context(), ZoneRecord{Zone: "example.com.", Record: orig}); err != nil {
		t.Fatalf("CleanUpRecord: %v", err)
	}
	if len(provider.deleted) != 1 {
		t.Fatalf("expected 1 deleted record, got %d", len(provider.deleted))
	}
	txt, ok := provider.deleted[0].Record.(libdns.TXT)
	if !ok {
		t.Fatalf("got %T, want libdns.TXT", provider.deleted[0].Record)
	}
	if pd, ok := txt.ProviderData.(map[string]string); !ok || pd["id"] != "123" {
		t.Fatalf("ProviderData lost: %#v", txt.ProviderData)
	}
}

func TestDNSPersist01SolverLifecycle(t *testing.T) {
	clearFqdnCache()
	soaServer := serveTestNameserver(t, func(r *miekgdns.Msg) []miekgdns.RR {
		q := r.Question[0]
		if q.Qtype == miekgdns.TypeSOA && q.Name == "example.com." {
			return []miekgdns.RR{&miekgdns.SOA{
				Hdr:     miekgdns.RR_Header{Name: "example.com.", Rrtype: miekgdns.TypeSOA, Class: miekgdns.ClassINET, Ttl: 60},
				Ns:      "ns1.example.com.",
				Mbox:    "hostmaster.example.com.",
				Refresh: 60,
			}}
		}
		return nil
	})

	provider := &recordingDNSProvider{}
	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	acct := acme.Account{
		Location:   "https://acme.example/acct/42",
		PrivateKey: acctKey,
	}
	solver := &DNSPersist01Solver{
		DNSManager: DNSManager{
			DNSProvider:        provider,
			Resolvers:          []string{soaServer},
			PropagationTimeout: -1, // skip live wait
		},
		AncestorDomain: "example.com",
		Wildcard:       true,
		Account:        acct,
	}

	chal := acme.Challenge{
		Type:              acme.ChallengeTypeDNSPersist01,
		Identifier:        acme.Identifier{Type: "dns", Value: "app.example.com"},
		IssuerDomainNames: []string{"ca.example"},
	}

	ctx := t.Context()
	if err := solver.Present(ctx, chal); err != nil {
		t.Fatalf("Present: %v", err)
	}
	if len(provider.appended) != 1 {
		t.Fatalf("expected 1 appended record, got %d", len(provider.appended))
	}
	rr := provider.appended[0].Record.RR()
	if rr.Type != "TXT" || rr.Name != "_validation-persist" {
		t.Errorf("got record %+v, want TXT _validation-persist", rr)
	}
	if !strings.Contains(rr.Data, "ca.example") || !strings.Contains(rr.Data, "accountdigest=sha-256/") || !strings.Contains(rr.Data, "policy=wildcard") {
		t.Errorf("unexpected dns-persist-01 TXT value: %q", rr.Data)
	}

	if err := solver.Wait(ctx, chal); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	payload, err := solver.Payload(ctx, chal)
	if err != nil {
		t.Fatalf("Payload: %v", err)
	}
	opts, ok := payload.(acme.DNSPersist01Options)
	if !ok || opts.AncestorDomain != "example.com" {
		t.Fatalf("Payload = %#v, want DNSPersist01Options{AncestorDomain: example.com}", payload)
	}

	// Default CleanUp preserves the persistent record!
	if err := solver.CleanUp(ctx, chal); err != nil {
		t.Fatalf("CleanUp (persist): %v", err)
	}
	if len(provider.deleted) != 0 {
		t.Fatalf("expected persistent record NOT to be deleted by default, got %d deletes", len(provider.deleted))
	}

	// With RemoveOnCleanUp=true, CleanUp deletes it.
	solver.RemoveOnCleanUp = true
	if err := solver.Present(ctx, chal); err != nil {
		t.Fatal(err)
	}
	if err := solver.CleanUp(ctx, chal); err != nil {
		t.Fatalf("CleanUp (remove): %v", err)
	}
	if len(provider.deleted) != 1 {
		t.Fatalf("expected 1 delete when RemoveOnCleanUp=true, got %d", len(provider.deleted))
	}
}

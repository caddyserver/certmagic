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

package dns

import (
	"context"
	"fmt"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

// DNSPersist01Solver solves ACME dns-persist-01 challenges
// (draft-ietf-acme-dns-persist-04) using a libdns provider.
//
// Unlike dns-01, dns-persist-01 publishes a persistent TXT record bound to the
// ACME account URI (and optional ancestor/wildcard/expiry policy) at
// _validation-persist.<domain>, enabling zero-DNS-write renewals and short-lived
// or MTC certificates. By default CleanUp leaves the persistent record in place;
// set RemoveOnCleanUp to delete it after validation.
//
// When registered in certmagic.ACMEChallengeConfig.Solvers under
// acme.ChallengeTypeDNSPersist01, the active ACME account is automatically
// supplied via context. When using this solver standalone with acmez, set
// Account explicitly.
type DNSPersist01Solver struct {
	DNSManager

	// IssuerDomainName selects one of the CA's advertised issuerDomainNames.
	// If empty, the first advertised name on the challenge is chosen.
	IssuerDomainName string

	// AncestorDomain optionally authorizes a proper parent domain (sent to the
	// CA in the challenge response payload via acmez.Payloader).
	AncestorDomain string

	// Wildcard authorizes wildcard and subdomain issuance in the TXT record.
	Wildcard bool

	// PersistUntil optionally limits the record's validity lifetime.
	PersistUntil time.Time

	// OmitDomain omits domain binding to allow cross-domain reuse.
	OmitDomain bool

	// RemoveOnCleanUp deletes the published TXT record in CleanUp.
	// Defaults to false so persistent records remain for future renewals.
	RemoveOnCleanUp bool

	// Account optionally provides the ACME account when not using certmagic's
	// ACMEIssuer context injection.
	Account acme.Account
}

func (s *DNSPersist01Solver) accountFor(ctx context.Context) (acme.Account, error) {
	if acct, ok := certmagic.ACMEAccountFromContext(ctx); ok && acct.Location != "" {
		return acct, nil
	}
	if s.Account.Location != "" {
		return s.Account, nil
	}
	return acme.Account{}, fmt.Errorf("dns-persist-01 requires an ACME account with a Location URI")
}

func (s *DNSPersist01Solver) optionsFor(challenge acme.Challenge) (acme.DNSPersist01Options, error) {
	issuerName := s.IssuerDomainName
	if issuerName == "" {
		if len(challenge.IssuerDomainNames) == 0 {
			return acme.DNSPersist01Options{}, fmt.Errorf("dns-persist-01 challenge did not advertise any issuerDomainNames")
		}
		issuerName = challenge.IssuerDomainNames[0]
	}
	return acme.DNSPersist01Options{
		IssuerDomainName: issuerName,
		AncestorDomain:   s.AncestorDomain,
		Wildcard:         s.Wildcard || challenge.Wildcard,
		PersistUntil:     s.PersistUntil,
		OmitDomain:       s.OmitDomain,
	}, nil
}

// Present publishes the persistent _validation-persist TXT record.
func (s *DNSPersist01Solver) Present(ctx context.Context, challenge acme.Challenge) error {
	acct, err := s.accountFor(ctx)
	if err != nil {
		return err
	}
	opts, err := s.optionsFor(challenge)
	if err != nil {
		return err
	}
	dnsName, txtValue, err := challenge.DNSPersist01TXTRecord(acct, opts)
	if err != nil {
		return fmt.Errorf("building dns-persist-01 TXT record: %w", err)
	}
	if s.OverrideDomain != "" {
		dnsName = s.OverrideDomain
	}

	zrec, err := s.DNSManager.CreateRecord(ctx, dnsName, "TXT", txtValue)
	if err != nil {
		return err
	}
	s.saveDNSPresentMemory(dnsPresentMemory{dnsName: dnsName, zoneRec: zrec})
	return nil
}

// Wait waits for the published persistent TXT record to propagate.
func (s *DNSPersist01Solver) Wait(ctx context.Context, challenge acme.Challenge) error {
	acct, err := s.accountFor(ctx)
	if err != nil {
		return err
	}
	opts, err := s.optionsFor(challenge)
	if err != nil {
		return err
	}
	dnsName, txtValue, err := challenge.DNSPersist01TXTRecord(acct, opts)
	if err != nil {
		return err
	}
	if s.OverrideDomain != "" {
		dnsName = s.OverrideDomain
	}

	mem, err := s.getDNSPresentMemory(dnsName, "TXT", txtValue)
	if err != nil {
		return err
	}
	return s.DNSManager.Wait(ctx, mem.zoneRec)
}

// Payload implements [acmez.Payloader], returning the DNSPersist01Options so
// any AncestorDomain is included in the ACME challenge response body.
func (s *DNSPersist01Solver) Payload(_ context.Context, challenge acme.Challenge) (any, error) {
	opts, err := s.optionsFor(challenge)
	if err != nil {
		return nil, err
	}
	if opts.AncestorDomain == "" {
		return nil, nil
	}
	return opts, nil
}

// CleanUp forgets in-memory record state and, only if RemoveOnCleanUp is true,
// deletes the DNS TXT record.
func (s *DNSPersist01Solver) CleanUp(ctx context.Context, challenge acme.Challenge) error {
	acct, err := s.accountFor(ctx)
	if err != nil {
		return nil
	}
	opts, err := s.optionsFor(challenge)
	if err != nil {
		return nil
	}
	dnsName, txtValue, err := challenge.DNSPersist01TXTRecord(acct, opts)
	if err != nil {
		return nil
	}
	if s.OverrideDomain != "" {
		dnsName = s.OverrideDomain
	}
	defer s.deleteDNSPresentMemory(dnsName, txtValue)
	if !s.RemoveOnCleanUp {
		return nil
	}
	mem, err := s.getDNSPresentMemory(dnsName, "TXT", txtValue)
	if err != nil {
		return err
	}
	return s.DNSManager.CleanUpRecord(ctx, mem.zoneRec)
}

var (
	_ acmez.Solver    = (*DNSPersist01Solver)(nil)
	_ acmez.Waiter    = (*DNSPersist01Solver)(nil)
	_ acmez.Payloader = (*DNSPersist01Solver)(nil)
)

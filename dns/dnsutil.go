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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	miekgdns "github.com/miekg/dns"
)

// Code in this file adapted from go-acme/lego, July 2020:
// https://github.com/go-acme/lego
// by Ludovic Fernandez and Dominik Menke.

// FindZoneByFQDN determines the zone apex for fqdn by recursing up the domain
// labels until the nameserver returns a SOA record in the answer section.
func FindZoneByFQDN(ctx context.Context, logger *slog.Logger, fqdn string, nameservers []string) (string, error) {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	soa, err := lookupSoaByFqdn(ctx, logger, fqdn, nameservers)
	if err != nil {
		return "", err
	}
	return soa.zone, nil
}

func lookupSoaByFqdn(ctx context.Context, logger *slog.Logger, fqdn string, nameservers []string) (*soaCacheEntry, error) {
	logger = logger.With(slog.String("component", "soa_lookup"))

	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}

	fqdnSOACacheMu.Lock()
	defer fqdnSOACacheMu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if ent := fqdnSOACache[fqdn]; ent != nil && !ent.isExpired() {
		logger.Debug("using cached SOA result", slog.String("entry", ent.zone))
		return ent, nil
	}

	ent, err := fetchSoaByFqdn(ctx, logger, fqdn, nameservers)
	if err != nil {
		return nil, err
	}

	if len(fqdnSOACache) >= 1000 {
		for key := range fqdnSOACache {
			delete(fqdnSOACache, key)
			break
		}
	}
	fqdnSOACache[fqdn] = ent
	return ent, nil
}

func fetchSoaByFqdn(ctx context.Context, logger *slog.Logger, fqdn string, nameservers []string) (*soaCacheEntry, error) {
	var err error
	var in *miekgdns.Msg

	labelIndexes := miekgdns.Split(fqdn)
	for _, index := range labelIndexes {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		domain := fqdn[index:]
		in, err = dnsQuery(ctx, domain, miekgdns.TypeSOA, nameservers, true)
		if err != nil || in == nil {
			continue
		}
		logger.Debug("fetched SOA", slog.String("msg", in.String()))

		switch in.Rcode {
		case miekgdns.RcodeSuccess:
			if len(in.Answer) == 0 || dnsMsgContainsCNAME(in) {
				continue
			}
			for _, ans := range in.Answer {
				if soa, ok := ans.(*miekgdns.SOA); ok {
					return newSoaCacheEntry(soa), nil
				}
			}
		case miekgdns.RcodeNameError:
			// NXDOMAIN
		default:
			return nil, fmt.Errorf("unexpected response code %q for %s", miekgdns.RcodeToString[in.Rcode], domain)
		}
	}

	return nil, fmt.Errorf("could not find the start of authority for %s%s", fqdn, formatDNSError(in, err))
}

func dnsMsgContainsCNAME(msg *miekgdns.Msg) bool {
	for _, ans := range msg.Answer {
		if _, ok := ans.(*miekgdns.CNAME); ok {
			return true
		}
	}
	return false
}

func dnsQuery(ctx context.Context, fqdn string, rtype uint16, nameservers []string, recursive bool) (*miekgdns.Msg, error) {
	m := createDNSMsg(fqdn, rtype, recursive)
	var in *miekgdns.Msg
	var err error
	for _, ns := range nameservers {
		in, err = sendDNSQuery(ctx, m, ns)
		if err == nil && len(in.Answer) > 0 {
			break
		}
	}
	return in, err
}

func createDNSMsg(fqdn string, rtype uint16, recursive bool) *miekgdns.Msg {
	m := new(miekgdns.Msg)
	m.SetQuestion(fqdn, rtype)
	m.SetEdns0(1232, false)
	if !recursive {
		m.RecursionDesired = false
	}
	return m
}

func sendDNSQuery(ctx context.Context, m *miekgdns.Msg, ns string) (*miekgdns.Msg, error) {
	udp := &miekgdns.Client{Net: "udp", Timeout: dnsTimeout}
	in, _, err := udp.ExchangeContext(ctx, m, ns)
	truncated := in != nil && in.Truncated
	timeoutErr := err != nil && strings.Contains(err.Error(), "timeout")
	if truncated || timeoutErr {
		tcp := &miekgdns.Client{Net: "tcp", Timeout: dnsTimeout}
		in, _, err = tcp.ExchangeContext(ctx, m, ns)
	}
	return in, err
}

func formatDNSError(msg *miekgdns.Msg, err error) string {
	var parts []string
	if msg != nil {
		parts = append(parts, miekgdns.RcodeToString[msg.Rcode])
	}
	if err != nil {
		parts = append(parts, err.Error())
	}
	if len(parts) > 0 {
		return ": " + strings.Join(parts, " ")
	}
	return ""
}

type soaCacheEntry struct {
	zone      string
	primaryNs string
	expires   time.Time
}

func newSoaCacheEntry(soa *miekgdns.SOA) *soaCacheEntry {
	return &soaCacheEntry{
		zone:      soa.Hdr.Name,
		primaryNs: soa.Ns,
		expires:   time.Now().Add(time.Duration(soa.Refresh) * time.Second),
	}
}

func (cache *soaCacheEntry) isExpired() bool {
	return time.Now().After(cache.expires)
}

func systemOrDefaultNameservers(path string, defaults []string) []string {
	config, err := miekgdns.ClientConfigFromFile(path)
	if err != nil || len(config.Servers) == 0 {
		return defaults
	}
	return config.Servers
}

func populateNameserverPorts(servers []string) {
	for i := range servers {
		_, port, _ := net.SplitHostPort(servers[i])
		if port == "" {
			servers[i] = net.JoinHostPort(servers[i], "53")
		}
	}
}

func checkDNSPropagation(ctx context.Context, logger *slog.Logger, fqdn string, recType uint16, expectedValue string, checkAuthoritativeServers bool, resolvers []string) (bool, error) {
	logger = logger.With(slog.String("component", "propagation"))

	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}

	if recType != miekgdns.TypeCNAME {
		r, err := dnsQuery(ctx, fqdn, recType, resolvers, true)
		if err != nil {
			return false, fmt.Errorf("CNAME dns query: %w", err)
		}
		if r.Rcode == miekgdns.RcodeSuccess {
			fqdn = updateDomainWithCName(r, fqdn)
		}
	}

	if checkAuthoritativeServers {
		authoritativeServers, err := lookupNameservers(ctx, logger, fqdn, resolvers)
		if err != nil {
			return false, fmt.Errorf("looking up authoritative nameservers: %w", err)
		}
		populateNameserverPorts(authoritativeServers)
		resolvers = authoritativeServers
	}
	logger.Debug("checking authoritative nameservers", slog.Any("resolvers", resolvers))

	return checkAuthoritativeNss(ctx, fqdn, recType, expectedValue, checkAuthoritativeServers, resolvers)
}

func checkAuthoritativeNss(ctx context.Context, fqdn string, recType uint16, expectedValue string, requireAll bool, nameservers []string) (bool, error) {
	for _, ns := range nameservers {
		r, err := dnsQuery(ctx, fqdn, recType, []string{ns}, true)
		if err != nil {
			return false, fmt.Errorf("querying authoritative nameservers: %w", err)
		}
		if r.Rcode != miekgdns.RcodeSuccess {
			if r.Rcode == miekgdns.RcodeNameError || r.Rcode == miekgdns.RcodeServerFailure {
				return false, nil
			}
			return false, fmt.Errorf("NS %s returned %s for %s", ns, miekgdns.RcodeToString[r.Rcode], fqdn)
		}

		found := false
		for _, rr := range r.Answer {
			switch recType {
			case miekgdns.TypeTXT:
				if txt, ok := rr.(*miekgdns.TXT); ok {
					if strings.Join(txt.Txt, "") == expectedValue {
						found = true
					}
				}
			case miekgdns.TypeCNAME:
				if cname, ok := rr.(*miekgdns.CNAME); ok {
					if strings.TrimSuffix(cname.Target, ".") == strings.TrimSuffix(expectedValue, ".") {
						found = true
					}
				}
			default:
				return false, fmt.Errorf("unsupported record type: %d", recType)
			}
		}

		if found && !requireAll {
			return true, nil
		}
		if requireAll && !found {
			return false, nil
		}
	}
	return requireAll, nil
}

func lookupNameservers(ctx context.Context, logger *slog.Logger, fqdn string, resolvers []string) ([]string, error) {
	zone, err := FindZoneByFQDN(ctx, logger, fqdn, resolvers)
	if err != nil {
		return nil, fmt.Errorf("could not determine zone for %q: %w", fqdn, err)
	}
	r, err := dnsQuery(ctx, zone, miekgdns.TypeNS, resolvers, true)
	if err != nil {
		return nil, fmt.Errorf("querying NS resolver for zone %q: %w", zone, err)
	}
	var authoritativeNss []string
	for _, rr := range r.Answer {
		if ns, ok := rr.(*miekgdns.NS); ok {
			authoritativeNss = append(authoritativeNss, strings.ToLower(ns.Ns))
		}
	}
	if len(authoritativeNss) > 0 {
		return authoritativeNss, nil
	}
	return nil, errors.New("could not determine authoritative nameservers")
}

func updateDomainWithCName(r *miekgdns.Msg, fqdn string) string {
	for _, rr := range r.Answer {
		if cn, ok := rr.(*miekgdns.CNAME); ok && cn.Hdr.Name == fqdn {
			return cn.Target
		}
	}
	return fqdn
}

// RecursiveNameservers returns custom nameservers if provided, or falls back
// to resolv.conf and public defaults, ensuring every entry includes a port.
func RecursiveNameservers(custom []string) []string {
	var servers []string
	if len(custom) == 0 {
		servers = systemOrDefaultNameservers(defaultResolvConf, defaultNameservers)
	} else {
		servers = make([]string, len(custom))
		copy(servers, custom)
	}
	populateNameserverPorts(servers)
	return servers
}

var defaultNameservers = []string{
	"8.8.8.8:53",
	"8.8.4.4:53",
	"1.1.1.1:53",
	"1.0.0.1:53",
}

var dnsTimeout = 10 * time.Second

var (
	fqdnSOACache   = map[string]*soaCacheEntry{}
	fqdnSOACacheMu sync.Mutex
)

const defaultResolvConf = "/etc/resolv.conf"

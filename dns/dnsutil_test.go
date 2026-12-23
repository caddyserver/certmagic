package dns

import (
	"context"
	"log/slog"
	"net"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	miekgdns "github.com/miekg/dns"
)

func TestLookupNameserversOK(t *testing.T) {
	testCases := []struct {
		fqdn string
		nss  []string
	}{
		{
			fqdn: "physics.georgetown.edu.",
			nss:  []string{"ns.b1ddi.physics.georgetown.edu.", "ns4.georgetown.edu.", "ns5.georgetown.edu.", "ns6.georgetown.edu."},
		},
	}

	for i, test := range testCases {
		t.Run(test.fqdn, func(t *testing.T) {
			t.Parallel()

			nss, err := lookupNameservers(context.Background(), slog.New(slog.DiscardHandler), test.fqdn, RecursiveNameservers(nil))
			if err != nil {
				t.Errorf("Expected no error, got: %v", err)
			}

			sort.Strings(nss)
			sort.Strings(test.nss)

			if !reflect.DeepEqual(test.nss, nss) {
				t.Errorf("Test %d: expected %+v but got %+v", i, test.nss, nss)
			}
		})
	}
}

func TestLookupNameserversErr(t *testing.T) {
	_, err := lookupNameservers(context.Background(), slog.New(slog.DiscardHandler), "_null.n0n0.", nil)
	if err == nil {
		t.Fatal("expected error, got none")
	}
	if !strings.Contains(err.Error(), "could not determine zone") {
		t.Errorf("expected error to contain 'could not determine zone', got %q", err.Error())
	}
}

var findXByFqdnTestCases = []struct {
	desc          string
	fqdn          string
	zone          string
	nameservers   []string
	expectedError string
	skipTest      bool
}{
	{
		desc:        "domain is a CNAME",
		fqdn:        "scholar.google.com.",
		zone:        "google.com.",
		nameservers: RecursiveNameservers(nil),
	},
	{
		desc:        "domain is a non-existent subdomain",
		fqdn:        "foo.google.com.",
		zone:        "google.com.",
		nameservers: RecursiveNameservers(nil),
	},
	{
		desc:        "domain is a eTLD",
		fqdn:        "example.com.ac.",
		zone:        "ac.",
		nameservers: RecursiveNameservers(nil),
	},
	{
		desc:        "domain is a cross-zone CNAME",
		fqdn:        "cross-zone-example.assets.sh.",
		zone:        "assets.sh.",
		nameservers: RecursiveNameservers(nil),
	},
	{
		desc:          "NXDOMAIN",
		fqdn:          "test.loho.jkl.",
		zone:          "loho.jkl.",
		nameservers:   []string{"1.1.1.1:53"},
		expectedError: "could not find the start of authority for test.loho.jkl.: NXDOMAIN",
	},
	{
		desc:        "several non existent nameservers",
		fqdn:        "scholar.google.com.",
		zone:        "google.com.",
		nameservers: []string{":7053", ":8053", "1.1.1.1:53"},
		skipTest:    runtime.GOOS == "windows",
	},
	{
		desc:          "only non existent nameservers",
		fqdn:          "scholar.google.com.",
		zone:          "google.com.",
		nameservers:   []string{":7053", ":8053", ":9053"},
		expectedError: "could not find the start of authority for scholar.google.com.:",
		skipTest:      runtime.GOOS == "windows",
	},
	{
		desc:          "no nameservers",
		fqdn:          "test.ldez.com.",
		zone:          "ldez.com.",
		nameservers:   []string{},
		expectedError: "could not find the start of authority for test.ldez.com.",
	},
}

func TestFindZoneByFqdn(t *testing.T) {
	for i, test := range findXByFqdnTestCases {
		t.Run(test.desc, func(t *testing.T) {
			if test.skipTest {
				t.Skip("skipping test")
			}
			clearFqdnCache()

			zone, err := FindZoneByFQDN(context.Background(), slog.New(slog.DiscardHandler), test.fqdn, test.nameservers)
			if test.expectedError != "" {
				if err == nil {
					t.Errorf("test %d: expected error, got none", i)
					return
				}
				if !strings.Contains(err.Error(), test.expectedError) {
					t.Errorf("test %d: expected error to contain %q, got %q", i, test.expectedError, err.Error())
				}
			} else {
				if err != nil {
					t.Errorf("test %d: unexpected error: %v", i, err)
				}
				if zone != test.zone {
					t.Errorf("test %d: expected zone %q, got %q", i, test.zone, zone)
				}
			}
		})
	}
}

func TestResolveConfServers(t *testing.T) {
	testCases := []struct {
		fixture  string
		expected []string
		defaults []string
	}{
		{
			fixture:  "../testdata/resolv.conf.1",
			defaults: []string{"127.0.0.1:53"},
			expected: []string{"10.200.3.249", "10.200.3.250:5353", "2001:4860:4860::8844", "[10.0.0.1]:5353"},
		},
		{
			fixture:  "../testdata/resolv.conf.nonexistent",
			defaults: []string{"127.0.0.1:53"},
			expected: []string{"127.0.0.1:53"},
		},
	}

	for i, test := range testCases {
		t.Run(test.fixture, func(t *testing.T) {
			result := systemOrDefaultNameservers(test.fixture, test.defaults)
			sort.Strings(result)
			sort.Strings(test.expected)
			if !reflect.DeepEqual(test.expected, result) {
				t.Errorf("Test %d: got %v, want %v", i, result, test.expected)
			}
		})
	}
}

func TestRecursiveNameserversAddsPort(t *testing.T) {
	custom := []string{"127.0.0.1", "ns1.google.com:43"}
	wantPorts := []string{"53", "43"}
	results := RecursiveNameservers(custom)

	if !reflect.DeepEqual(custom, []string{"127.0.0.1", "ns1.google.com:43"}) {
		t.Errorf("custom nameservers modified: %v", custom)
	}
	if len(results) != len(wantPorts) {
		t.Fatalf("got %d results, want %d", len(results), len(wantPorts))
	}
	for i, res := range results {
		_, port, err := net.SplitHostPort(res)
		if err != nil || port != wantPorts[i] {
			t.Errorf("result %d (%q): port=%q err=%v, want %q", i, res, port, err, wantPorts[i])
		}
	}
}

func TestRecursiveNameserversDefaults(t *testing.T) {
	if len(RecursiveNameservers(nil)) < 1 {
		t.Error("expected at least 1 default nameserver for nil")
	}
	if len(RecursiveNameservers([]string{})) < 1 {
		t.Error("expected at least 1 default nameserver for empty")
	}
}

func clearFqdnCache() {
	fqdnSOACacheMu.Lock()
	fqdnSOACache = make(map[string]*soaCacheEntry)
	fqdnSOACacheMu.Unlock()
}

func serveTestNameserver(t *testing.T, handler func(r *miekgdns.Msg) []miekgdns.RR) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &miekgdns.Server{
		PacketConn: pc,
		Handler: miekgdns.HandlerFunc(func(w miekgdns.ResponseWriter, r *miekgdns.Msg) {
			m := new(miekgdns.Msg)
			m.SetReply(r)
			if handler != nil {
				m.Answer = append(m.Answer, handler(r)...)
			}
			_ = w.WriteMsg(m)
		}),
	}
	go server.ActivateAndServe()
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func TestCheckAuthoritativeNss(t *testing.T) {
	const expectedValue = "propagation-test-value"
	hasRecord := serveTestNameserver(t, func(*miekgdns.Msg) []miekgdns.RR {
		return []miekgdns.RR{&miekgdns.TXT{
			Hdr: miekgdns.RR_Header{Name: "_acme-challenge.example.com.", Rrtype: miekgdns.TypeTXT, Class: miekgdns.ClassINET, Ttl: 3600},
			Txt: []string{expectedValue},
		}}
	})
	missingRecord := serveTestNameserver(t, nil)

	for _, test := range []struct {
		desc       string
		requireAll bool
		servers    []string
		expected   bool
	}{
		{"all required: only first has record", true, []string{hasRecord, missingRecord}, false},
		{"all required: every server has record", true, []string{hasRecord, hasRecord}, true},
		{"any one: only second has record", false, []string{missingRecord, hasRecord}, true},
		{"any one: none has record", false, []string{missingRecord, missingRecord}, false},
	} {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()
			ready, err := checkAuthoritativeNss(context.Background(),
				"_acme-challenge.example.com.", miekgdns.TypeTXT,
				expectedValue, test.requireAll, test.servers)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ready != test.expected {
				t.Errorf("ready = %v, want %v", ready, test.expected)
			}
		})
	}
}

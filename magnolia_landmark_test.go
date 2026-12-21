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

//go:build go1.27 && acmez_mtc

package certmagic

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// TestMagnoliaLandmark requires the optional alternate API in mholt/acmez#68.
// Use a local module replacement and allow time for the next landmark:
// CERTMAGIC_TEST_MAGNOLIA=landmark go test -tags acmez_mtc -timeout 90m -count=1 -v -run '^TestMagnoliaLandmark$' .
func TestMagnoliaLandmark(t *testing.T) {
	if testing.Short() || os.Getenv("CERTMAGIC_TEST_MAGNOLIA") != "landmark" {
		t.Skip("set CERTMAGIC_TEST_MAGNOLIA=landmark for live issuance and deferred retrieval")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 85*time.Minute)
	defer cancel()
	issuer := magnoliaIssuer(t)
	standalone, keyPEM := issueMagnolia(t, ctx, issuer, StandardKeyGenerator{KeyType: MLDSA44})
	if len(standalone.OptionalAlternates) == 0 || len(standalone.TrustAnchorID) == 0 ||
		len(standalone.TrustAnchorGroups) == 0 {
		t.Fatal("missing standalone trust anchor metadata or optional alternate")
	}
	account, err := issuer.loadAccount(ctx, standalone.CA, issuer.getEmail())
	if err != nil {
		t.Fatal(err)
	}
	if account.Location != standalone.Account {
		t.Fatal("loaded a different ACME account")
	}
	client, err := issuer.newBasicACMEClient()
	if err != nil {
		t.Fatal(err)
	}
	for {
		chains, err := client.GetCertificateChain(ctx, account, standalone.OptionalAlternates[0])
		var pending *acme.CertificatePendingError
		if errors.As(err, &pending) {
			delay := time.Until(pending.RetryAfter)
			if delay <= 0 {
				delay = time.Minute
			}
			t.Logf("landmark pending, retrying in %v", delay)
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(delay):
				continue
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(chains) == 0 {
			t.Fatal("empty landmark response")
		}
		landmark := chains[0]
		// A landmark-relative trust anchor ID is caID.1.logNumber.landmark.
		suffix, ok := bytes.CutPrefix(landmark.TrustAnchorID, standalone.TrustAnchorID)
		if !ok || len(suffix) < 3 || suffix[0] != 1 || len(landmark.TrustAnchorGroups) == 0 {
			t.Fatalf("unexpected landmark trust anchor %x for CA %x", landmark.TrustAnchorID, standalone.TrustAnchorID)
		}
		if bytes.Equal(landmark.ChainPEM, standalone.ChainPEM) {
			t.Fatal("alternate returned the standalone certificate")
		}
		checkMagnoliaCertificate(t, ctx, landmark.ChainPEM, keyPEM)
		t.Logf("standalone ID %x, landmark ID %x", standalone.TrustAnchorID, landmark.TrustAnchorID)
		return
	}
}

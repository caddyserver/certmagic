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

// Package storagetest provides conformance tests for CertMagic storage backends.
package storagetest

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io/fs"
	"slices"
	"testing"

	"github.com/caddyserver/certmagic"
)

// TestCertificateStorage checks whole-resource operations and the logical
// asset views used by cleanup and export. Provide isolated storage and two
// distinct test certificates for the same names. Never use production keys.
func TestCertificateStorage(t *testing.T, s certmagic.CertificateStorage, first, replacement certmagic.CertificateResource) {
	t.Helper()
	ctx := t.Context()
	key := certmagic.StorageKeys.CertsSitePrefix("test-ca", first.NamesKey())
	if first.NamesKey() != replacement.NamesKey() || bytes.Equal(first.CertificatePEM, replacement.CertificatePEM) {
		t.Fatal("expected two distinct certificates with the same names")
	}
	crt, priv, meta := certmagic.StorageKeys.CertificateResourceKeys(key)
	for _, want := range []certmagic.CertificateResource{first, replacement} {
		if err := s.StoreCertificateResource(ctx, key, want); err != nil {
			t.Fatal(err)
		}
		got, err := s.LoadCertificateResource(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.CertificatePEM, want.CertificatePEM) || !bytes.Equal(got.PrivateKeyPEM, want.PrivateKeyPEM) || !slices.Equal(got.SANs, want.SANs) {
			t.Fatal("stored resource differs from input")
		}
		if _, err := tls.X509KeyPair(got.CertificatePEM, got.PrivateKeyPEM); err != nil {
			t.Fatal(err)
		}
		keys, err := s.List(ctx, key, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{crt, priv, meta} {
			if !slices.Contains(keys, k) || !s.Exists(ctx, k) {
				t.Fatalf("missing logical key %s", k)
			}
			stat, err := s.Stat(ctx, k)
			if err != nil || !stat.IsTerminal {
				t.Fatalf("stat %s: %v", k, err)
			}
			value, err := s.Load(ctx, k)
			if err != nil {
				t.Fatal(err)
			}
			switch k {
			case crt:
				if !bytes.Equal(value, want.CertificatePEM) {
					t.Fatal("incorrect certificate view")
				}
			case priv:
				if !bytes.Equal(value, want.PrivateKeyPEM) {
					t.Fatal("incorrect private key view")
				}
			case meta:
				var metadata certmagic.CertificateResource
				if err := json.Unmarshal(value, &metadata); err != nil {
					t.Fatal(err)
				}
				expected, err := json.Marshal(want)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range []certmagic.CertificateResource{metadata, got} {
					actual, err := json.Marshal(r)
					if err != nil || !bytes.Equal(actual, expected) {
						t.Fatal("incorrect certificate metadata")
					}
				}
			}
		}
	}
	for range 2 {
		if err := s.DeleteCertificateResource(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.LoadCertificateResource(ctx, key); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("load after delete: %v", err)
	}
	for _, k := range []string{crt, priv, meta} {
		if s.Exists(ctx, k) {
			t.Errorf("logical asset %s survived deletion", k)
		}
	}
}

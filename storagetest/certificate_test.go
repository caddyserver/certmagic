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

package storagetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/certmagic"
)

// atomicStorage guards the three assets of each certificate with a mutex.
type atomicStorage struct {
	*certmagic.FileStorage
	mu sync.RWMutex
}

func (s *atomicStorage) StoreCertificateResource(ctx context.Context, key string, cert certmagic.CertificateResource) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	metadata, err := json.Marshal(cert)
	if err != nil {
		return err
	}
	crt, priv, meta := certmagic.StorageKeys.CertificateResourceKeys(key)
	for k, value := range map[string][]byte{crt: cert.CertificatePEM, priv: cert.PrivateKeyPEM, meta: metadata} {
		if err := s.Store(ctx, k, value); err != nil {
			return err
		}
	}
	return nil
}

func (s *atomicStorage) LoadCertificateResource(ctx context.Context, key string) (certmagic.CertificateResource, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var cert certmagic.CertificateResource
	var metadata []byte
	crt, priv, meta := certmagic.StorageKeys.CertificateResourceKeys(key)
	for k, value := range map[string]*[]byte{crt: &cert.CertificatePEM, priv: &cert.PrivateKeyPEM, meta: &metadata} {
		var err error
		if *value, err = s.Load(ctx, k); err != nil {
			return certmagic.CertificateResource{}, err
		}
	}
	return cert, json.Unmarshal(metadata, &cert)
}

func (s *atomicStorage) DeleteCertificateResource(ctx context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	crt, priv, meta := certmagic.StorageKeys.CertificateResourceKeys(key)
	for _, k := range []string{crt, priv, meta} {
		if err := s.Delete(ctx, k); err != nil {
			return err
		}
	}
	return nil
}

func TestAtomicStorage(t *testing.T) {
	newCert := func(serial int64) certmagic.CertificateResource {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		names := []string{"example.com"}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: names, NotAfter: time.Now().Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		keyPEM, err := certmagic.PEMEncodePrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return certmagic.CertificateResource{
			SANs:           names,
			CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			PrivateKeyPEM:  keyPEM,
		}
	}
	TestCertificateStorage(t, &atomicStorage{FileStorage: &certmagic.FileStorage{Path: t.TempDir()}}, newCert(1), newCert(2))
}

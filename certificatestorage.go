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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"go.uber.org/zap"
)

// CertificateStorage is an optional extension of Storage for backends
// that can publish a certificate chain, private key and metadata together.
// The opaque key is StorageKeys.CertsSitePrefix for the issuer and the
// resource's NamesKey. It need not identify a single hostname.
//
// A resource load must return a consistent snapshot. Replacement and
// deletion must be atomic, even on error (an ambiguous result may leave
// either complete version). CertMagic does not retry failed resource
// operations as separate asset operations. The same concurrency, context
// and missing-key rules apply as for Storage.
//
// The ordinary Storage interface must expose the same data under the
// logical SiteCert, SitePrivateKey and SiteMeta keys for listing, cleanup,
// key reuse and storage transfers. These can be virtual views, but they
// must be writable: a resource stored as three separate assets, such as
// by a storage import or before the backend implemented this interface,
// must be returned by LoadCertificateResource. If it is reported missing
// instead, CertMagic obtains a new certificate. JSON
// encoding CertificateResource produces only the metadata. Store both
// PEM fields separately alongside it, including the complete chain.
type CertificateStorage interface {
	Storage
	StoreCertificateResource(ctx context.Context, key string, cert CertificateResource) error
	LoadCertificateResource(ctx context.Context, key string) (CertificateResource, error)
	// DeleteCertificateResource removes only the three resource assets.
	// It must preserve unrelated items such as archived compromised keys.
	DeleteCertificateResource(ctx context.Context, key string) error
}

// CertificateResourceKeys returns the logical asset keys for the opaque
// site prefix passed to CertificateStorage.
func (KeyBuilder) CertificateResourceKeys(key string) (certificate, privateKey, metadata string) {
	base := path.Join(key, path.Base(key))
	return base + ".crt", base + ".key", base + ".json"
}

// cacheForResource separates the two tiers only when one needs whole
// resources. Otherwise retain the existing per-asset cache behavior.
func cacheForResource(s Storage) (Storage, *localCacheStorage) {
	if ls, ok := s.(localCacheStorage); ok {
		_, remote := ls.Storage.(CertificateStorage)
		_, local := ls.local.(CertificateStorage)
		if remote || local {
			return ls.Storage, &ls
		}
	}
	return s, nil
}

func storeResource(ctx context.Context, s Storage, key string, cert CertificateResource) error {
	if cs, ok := s.(CertificateStorage); ok {
		return cs.StoreCertificateResource(ctx, key, cert)
	}
	meta, err := json.MarshalIndent(cert, "", "\t")
	if err != nil {
		return fmt.Errorf("encoding certificate metadata: %w", err)
	}
	crt, priv, metadata := StorageKeys.CertificateResourceKeys(key)
	return storeTx(ctx, s, []keyValue{
		{key: priv, value: cert.PrivateKeyPEM},
		{key: crt, value: cert.CertificatePEM},
		{key: metadata, value: meta},
	})
}

// The caller holds the folder lock through the authoritative write and
// any best-effort cache update.
func (cfg *Config) storeLockedResource(ctx context.Context, key string, cert CertificateResource) error {
	s, cache := cacheForResource(cfg.groundTruthStorage())
	if err := storeResource(ctx, s, key, cert); err != nil {
		return err
	}
	if cache != nil {
		cache.cacheResource(ctx, key, cert)
	}
	return nil
}

func (ls *localCacheStorage) cacheResource(ctx context.Context, key string, cert CertificateResource) {
	if err := storeResource(ctx, ls.local, key, cert); err != nil {
		ls.logger.Warn("caching certificate resource", zap.String("key", key), zap.Error(err))
		evictResource(ctx, ls.local, ls.logger, key)
	}
}

func evictResource(ctx context.Context, local Storage, logger *zap.Logger, key string) {
	if err := deleteResource(ctx, local, key); err != nil && !errors.Is(err, fs.ErrNotExist) {
		logger.Warn("evicting certificate resource", zap.String("key", key), zap.Error(err))
	}
}

func loadResource(ctx context.Context, s Storage, key string) (CertificateResource, error) {
	if cs, ok := s.(CertificateStorage); ok {
		return cs.LoadCertificateResource(ctx, key)
	}
	crt, priv, metadata := StorageKeys.CertificateResourceKeys(key)
	var res CertificateResource
	var err error
	res.PrivateKeyPEM, err = s.Load(ctx, priv)
	if err != nil {
		return CertificateResource{}, err
	}
	res.CertificatePEM, err = s.Load(ctx, crt)
	if err != nil {
		return CertificateResource{}, err
	}
	meta, err := s.Load(ctx, metadata)
	if err != nil {
		return CertificateResource{}, err
	}
	if err = json.Unmarshal(meta, &res); err != nil {
		return CertificateResource{}, fmt.Errorf("decoding certificate metadata: %w", err)
	}
	return res, nil
}

func loadStoredResource(ctx context.Context, storage Storage, key, issuerKey string) (CertificateResource, error) {
	s, cache := cacheForResource(storage)
	if cache != nil && cache.readLocal {
		res, err := loadResource(ctx, cache.local, key)
		if err == nil {
			res.issuerKey = issuerKey
			return res, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			cache.logger.Warn("loading cached certificate resource", zap.String("key", key), zap.Error(err))
		}
	}
	res, err := loadResource(ctx, s, key)
	if err != nil {
		return CertificateResource{}, err
	}
	res.issuerKey = issuerKey
	if cache != nil {
		cache.cacheResource(ctx, key, res)
	}
	return res, nil
}

// deleteResource preserves other assets such as archived keys. Callers
// deleting from authoritative storage must hold the folder lock.
func deleteResource(ctx context.Context, s Storage, key string) error {
	if cs, ok := s.(CertificateStorage); ok {
		return cs.DeleteCertificateResource(ctx, key)
	}
	crt, priv, meta := StorageKeys.CertificateResourceKeys(key)
	for _, asset := range []string{crt, priv, meta} {
		if err := s.Delete(ctx, asset); err != nil {
			return fmt.Errorf("deleting %s: %w", asset, err)
		}
	}
	return nil
}

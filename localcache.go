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
	"errors"
	"io/fs"
	"log/slog"
)

// cachedStorage returns the Storage to use for loading certificate assets when
// serving a certificate (reading through localCache if configured).
func cachedStorage(storage, localCache Storage, logger *slog.Logger) Storage {
	return certStorage(storage, localCache, true, logger)
}

// groundTruthStorage returns the Storage to use when the caller must observe
// authoritative cluster state (renewals, issuance, reloads), while still
// refreshing localCache on reads and writes.
func groundTruthStorage(storage, localCache Storage, logger *slog.Logger) Storage {
	return certStorage(storage, localCache, false, logger)
}

func certStorage(storage, localCache Storage, readLocal bool, logger *slog.Logger) Storage {
	if localCache == nil {
		return storage
	}
	if logger == nil {
		logger = slog.Default()
	}
	return localCacheStorage{
		Storage:   storage,
		local:     localCache,
		readLocal: readLocal,
		logger:    logger,
	}
}

// errUnusableCert means a certificate's assets were all loaded but do not make
// a usable certificate: they don't parse, or the certificate and private key
// don't belong together.
var errUnusableCert = errors.New("unusable certificate")

// localCacheStorage is a Storage that keeps a node-local copy of the items
// it reads from and writes to the embedded, authoritative Storage.
type localCacheStorage struct {
	Storage
	local     Storage
	readLocal bool
	logger    *slog.Logger
}

func (ls localCacheStorage) Load(ctx context.Context, key string) ([]byte, error) {
	if ls.readLocal {
		value, err := ls.local.Load(ctx, key)
		if err == nil {
			return value, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			ls.logger.Warn("loading from local cache; falling back to storage",
				slog.String("key", key),
				slog.Any("error", err))
		}
	}
	value, err := ls.Storage.Load(ctx, key)
	if err != nil {
		return nil, err
	}
	ls.cacheLocally(ctx, key, value)
	return value, nil
}

func (ls localCacheStorage) Store(ctx context.Context, key string, value []byte) error {
	err := ls.Storage.Store(ctx, key, value)
	if err != nil {
		return err
	}
	ls.cacheLocally(ctx, key, value)
	return nil
}

func (ls localCacheStorage) Delete(ctx context.Context, key string) error {
	err := ls.Storage.Delete(ctx, key)
	localErr := ls.local.Delete(ctx, key)
	if localErr != nil && !errors.Is(localErr, fs.ErrNotExist) {
		ls.logger.Warn("deleting from local cache",
			slog.String("key", key),
			slog.Any("error", localErr))
	}
	return err
}

func (ls localCacheStorage) cacheLocally(ctx context.Context, key string, value []byte) {
	err := ls.local.Store(ctx, key, value)
	if err != nil {
		ls.logger.Warn("storing in local cache",
			slog.String("key", key),
			slog.Any("error", err))
	}
}

var _ Storage = localCacheStorage{}

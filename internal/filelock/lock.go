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

// Package filelock implements native advisory locks on persistent files.
package filelock

import (
	"context"
	"errors"
	"os"
)

// Lock owns an open file descriptor until Release is called.
type Lock struct{ file *os.File }

// Acquire waits for the lock on filename or for ctx to expire.
func Acquire(ctx context.Context, filename string) (*Lock, error) {
	return acquire(ctx, filename, true)
}

// TryAcquire returns (nil, nil) if the lock is busy.
func TryAcquire(ctx context.Context, filename string) (*Lock, error) {
	return acquire(ctx, filename, false)
}

// Release unlocks the file and closes the descriptor. Never unlink the file while other
// processes may be waiting on the same inode.
func (l *Lock) Release() error {
	return errors.Join(unlock(l.file), l.file.Close())
}

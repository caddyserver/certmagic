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
	"log/slog"
	"runtime"
	"sync"
	"time"
)

type jobManager struct {
	mu                sync.Mutex
	maxConcurrentJobs int
	activeWorkers     int
	queue             []namedJob
	names             map[string]struct{}
}

func newJobManager(maxConcurrentJobs int) *jobManager {
	if maxConcurrentJobs <= 0 {
		maxConcurrentJobs = 1000
	}
	return &jobManager{
		maxConcurrentJobs: maxConcurrentJobs,
		names:             make(map[string]struct{}),
	}
}

type namedJob struct {
	name   string
	job    func() error
	logger *slog.Logger
}

// Submit enqueues job with the given deduplication name. If name is non-empty
// and a job with the same name is already queued or running, Submit is a no-op.
func (jm *jobManager) Submit(logger *slog.Logger, name string, job func() error) {
	if logger == nil {
		logger = slog.Default()
	}
	jm.mu.Lock()
	defer jm.mu.Unlock()
	if jm.names == nil {
		jm.names = make(map[string]struct{})
	}
	if name != "" {
		if _, ok := jm.names[name]; ok {
			return
		}
		jm.names[name] = struct{}{}
	}
	jm.queue = append(jm.queue, namedJob{name: name, job: job, logger: logger})
	if jm.activeWorkers < jm.maxConcurrentJobs {
		jm.activeWorkers++
		go jm.worker()
	}
}

func (jm *jobManager) worker() {
	defer func() {
		if err := recover(); err != nil {
			buf := make([]byte, stackTraceBufferSize)
			buf = buf[:runtime.Stack(buf, false)]
			slog.Default().Error("panic in certificate worker",
				slog.Any("panic", err),
				slog.String("stack", string(buf)))
		}
		jm.mu.Lock()
		jm.activeWorkers--
		jm.mu.Unlock()
	}()

	for {
		jm.mu.Lock()
		if len(jm.queue) == 0 {
			jm.mu.Unlock()
			return
		}
		next := jm.queue[0]
		jm.queue = jm.queue[1:]
		jm.mu.Unlock()

		func() {
			defer func() {
				if next.name != "" {
					jm.mu.Lock()
					delete(jm.names, next.name)
					jm.mu.Unlock()
				}
			}()
			if err := next.job(); err != nil {
				next.logger.Error("job failed", slog.Any("error", err))
			}
		}()
	}
}

// renewalBackoff tracks per-slot retry backoff for periodic background renewals.
type renewalBackoff struct {
	mu    sync.Mutex
	state map[string]*renewalBackoffState
}

func newRenewalBackoff() *renewalBackoff {
	return &renewalBackoff{
		state: make(map[string]*renewalBackoffState),
	}
}

type renewalBackoffState struct {
	nextAttempt  time.Time
	intervalIdx  int // -1 until the first failed attempt
	firstAttempt time.Time
}

func (rb *renewalBackoff) readyFor(name string) bool {
	return rb.readyForAsOf(name, time.Now())
}

func (rb *renewalBackoff) readyForAsOf(name string, asOf time.Time) bool {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	st, ok := rb.state[name]
	if !ok {
		return true
	}
	return !asOf.Before(st.nextAttempt)
}

func (rb *renewalBackoff) recordFailure(name string, now time.Time) (exhausted bool) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.state == nil {
		rb.state = make(map[string]*renewalBackoffState)
	}
	st, ok := rb.state[name]
	if !ok {
		st = &renewalBackoffState{intervalIdx: -1, firstAttempt: now}
		rb.state[name] = st
	}
	if now.Sub(st.firstAttempt) >= maxRetryDuration {
		delete(rb.state, name)
		return true
	}
	if st.intervalIdx < len(retryIntervals)-1 {
		st.intervalIdx++
	}
	st.nextAttempt = now.Add(retryIntervals[st.intervalIdx])
	return false
}

func (rb *renewalBackoff) clear(name string) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	delete(rb.state, name)
}

func doWithRetry(ctx context.Context, log *slog.Logger, f func(ctx context.Context, attempt int) error) error {
	if log == nil {
		log = slog.Default()
	}
	var attempts int
	start, intervalIndex := time.Now(), -1
	var err error

	for time.Since(start) < maxRetryDuration {
		var wait time.Duration
		if intervalIndex >= 0 {
			wait = retryIntervals[intervalIndex]
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
			err = f(ctx, attempts)
			attempts++
			if err == nil || errors.Is(err, context.Canceled) {
				return err
			}
			var errNoRetry ErrNoRetry
			if errors.As(err, &errNoRetry) {
				return err
			}
			if intervalIndex < len(retryIntervals)-1 {
				intervalIndex++
			}
			if time.Since(start) < maxRetryDuration {
				log.Error("will retry",
					slog.Any("error", err),
					slog.Int("attempt", attempts),
					slog.Duration("retrying_in", retryIntervals[intervalIndex]),
					slog.Duration("elapsed", time.Since(start)),
					slog.Duration("max_duration", maxRetryDuration))
			} else {
				log.Error("final attempt; giving up",
					slog.Any("error", err),
					slog.Int("attempt", attempts),
					slog.Duration("elapsed", time.Since(start)),
					slog.Duration("max_duration", maxRetryDuration))
				return err
			}
		}
	}
	return err
}

// ErrNoRetry wraps an error to signal that retries should stop early.
type ErrNoRetry struct{ Err error }

func (e ErrNoRetry) Unwrap() error { return e.Err }
func (e ErrNoRetry) Error() string { return e.Err.Error() }

var retryIntervals = []time.Duration{
	1 * time.Minute,
	2 * time.Minute,
	2 * time.Minute,
	5 * time.Minute, // elapsed: 10 min
	10 * time.Minute,
	10 * time.Minute,
	10 * time.Minute,
	20 * time.Minute, // elapsed: 1 hr
	20 * time.Minute,
	20 * time.Minute,
	20 * time.Minute, // elapsed: 2 hr
	30 * time.Minute,
	30 * time.Minute, // elapsed: 3 hr
	30 * time.Minute,
	30 * time.Minute, // elapsed: 4 hr
	30 * time.Minute,
	30 * time.Minute, // elapsed: 5 hr
	1 * time.Hour,    // elapsed: 6 hr
	1 * time.Hour,
	1 * time.Hour, // elapsed: 8 hr
	2 * time.Hour,
	2 * time.Hour, // elapsed: 12 hr
	3 * time.Hour,
	3 * time.Hour, // elapsed: 18 hr
	6 * time.Hour, // repeat for up to maxRetryDuration
}

const maxRetryDuration = 24 * time.Hour * 30

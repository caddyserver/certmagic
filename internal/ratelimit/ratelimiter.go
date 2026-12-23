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

package ratelimit

import (
	"context"
	"log/slog"
	"runtime"
	"sync"
	"time"
)

const stackTraceBufferSize = 1024 * 128

// New returns a rate limiter that allows up to maxEvents
// in a sliding window of size window. If maxEvents and window are
// both 0, or if maxEvents is non-zero and window is 0, rate limiting
// is disabled. This function panics if maxEvents is less than 0 or
// if maxEvents is 0 and window is non-zero.
func New(maxEvents int, window time.Duration) *RingBuffer {
	if maxEvents < 0 {
		panic("maxEvents cannot be less than zero")
	}
	if maxEvents == 0 && window != 0 {
		panic("ratelimit.New: invalid configuration: maxEvents = 0 and window != 0 would not allow any events")
	}
	rb := &RingBuffer{
		window:  window,
		ring:    make([]time.Time, maxEvents),
		started: make(chan struct{}),
		stopped: make(chan struct{}),
		ticket:  make(chan struct{}),
	}
	go rb.loop()
	<-rb.started
	return rb
}

// RingBuffer uses a ring to enforce rate limits consisting of a maximum
// number of events within a single sliding window of a given duration.
type RingBuffer struct {
	window   time.Duration
	ring     []time.Time // maxEvents == len(ring)
	cursor   int         // always points to the oldest timestamp
	mu       sync.Mutex  // protects ring, cursor, and window
	started  chan struct{}
	stopped  chan struct{}
	stopOnce sync.Once
	ticket   chan struct{}
}

// Stop cleans up r's scheduling goroutine. Safe to call multiple times.
func (r *RingBuffer) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopped)
	})
}

func (r *RingBuffer) loop() {
	defer func() {
		if err := recover(); err != nil {
			buf := make([]byte, stackTraceBufferSize)
			buf = buf[:runtime.Stack(buf, false)]
			slog.Default().Error("panic in ring buffer rate limiter",
				slog.Any("panic", err),
				slog.String("stack", string(buf)))
		}
	}()

	for {
		select {
		case <-r.stopped:
			return
		default:
		}

		r.mu.Lock()
		ringLen := len(r.ring)
		window := r.window
		var then time.Time
		if ringLen > 0 {
			then = r.ring[r.cursor].Add(window)
		}
		r.mu.Unlock()

		if ringLen == 0 {
			if window == 0 {
				r.permit()
				continue
			}
			panic("invalid configuration: maxEvents = 0 and window != 0 does not allow any events")
		}

		waitDuration := time.Until(then)
		waitTimer := time.NewTimer(waitDuration)
		select {
		case <-waitTimer.C:
			r.permit()
		case <-r.stopped:
			waitTimer.Stop()
			return
		}
	}
}

// Allow returns true if the event is allowed to happen right now.
func (r *RingBuffer) Allow() bool {
	select {
	case <-r.ticket:
		return true
	default:
		return false
	}
}

// Wait blocks until the event is allowed to occur or ctx is canceled.
func (r *RingBuffer) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-r.stopped:
		return context.Canceled
	case <-r.ticket:
		return nil
	}
}

// MaxEvents returns the maximum number of events allowed in the sliding window.
func (r *RingBuffer) MaxEvents() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ring)
}

// SetMaxEvents changes the maximum number of events allowed in the sliding window.
func (r *RingBuffer) SetMaxEvents(maxEvents int) {
	newRing := make([]time.Time, maxEvents)
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.window != 0 && maxEvents == 0 {
		panic("SetMaxEvents: invalid configuration: maxEvents = 0 and window != 0 would not allow any events")
	}
	if maxEvents == len(r.ring) {
		return
	}

	sizeDiff := len(r.ring) - maxEvents
	for range sizeDiff {
		r.advance()
	}

	if len(r.ring) > 0 {
		startCursor := r.cursor
		for i := range newRing {
			newRing[i] = r.ring[r.cursor]
			r.advance()
			if r.cursor == startCursor {
				break
			}
		}
	}

	r.ring = newRing
	r.cursor = 0
}

// Window returns the size of the sliding window.
func (r *RingBuffer) Window() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.window
}

// SetWindow changes r's sliding window duration.
func (r *RingBuffer) SetWindow(window time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if window != 0 && len(r.ring) == 0 {
		panic("SetWindow: invalid configuration: maxEvents = 0 and window != 0 would not allow any events")
	}
	r.window = window
}

func (r *RingBuffer) permit() {
	for {
		select {
		case r.started <- struct{}{}:
			continue
		case <-r.stopped:
			return
		case r.ticket <- struct{}{}:
			r.mu.Lock()
			if len(r.ring) > 0 {
				r.ring[r.cursor] = time.Now()
				r.advance()
			}
			r.mu.Unlock()
			return
		}
	}
}

func (r *RingBuffer) advance() {
	r.cursor++
	if r.cursor >= len(r.ring) {
		r.cursor = 0
	}
}

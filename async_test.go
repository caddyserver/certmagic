package certmagic

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestJobManagerCleansUpAfterJobPanic(t *testing.T) {
	origDefault := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(origDefault) })

	jm := newJobManager(10)
	logger := slog.New(slog.DiscardHandler)

	jm.Submit(logger, "renewal_X", func() error {
		panic("simulated panic from acme library")
	})

	if !waitUntil(time.Second, func() bool {
		jm.mu.Lock()
		defer jm.mu.Unlock()
		_, nameStillTracked := jm.names["renewal_X"]
		return !nameStillTracked && jm.activeWorkers == 0
	}) {
		jm.mu.Lock()
		_, nameStillTracked := jm.names["renewal_X"]
		active := jm.activeWorkers
		jm.mu.Unlock()
		t.Fatalf("worker did not clean up after panic: name still tracked=%v, activeWorkers=%d (want false, 0)",
			nameStillTracked, active)
	}

	var ran int32
	jm.Submit(logger, "renewal_X", func() error {
		atomic.StoreInt32(&ran, 1)
		return nil
	})
	if !waitUntil(time.Second, func() bool {
		return atomic.LoadInt32(&ran) == 1
	}) {
		t.Fatal("second Submit with the same name was silently dropped after panic")
	}
}

func TestDoWithRetryReturnsNilOnSuccess(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	err := doWithRetry(context.Background(), logger, func(ctx context.Context, attempt int) error {
		if attempt != 0 {
			t.Errorf("attempt = %d, want 0", attempt)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("expected nil error on success, got: %v", err)
	}
}

func TestDoWithRetryReturnsErrorOnErrNoRetry(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	expectedErr := fmt.Errorf("permanent failure")

	callCount := 0
	err := doWithRetry(context.Background(), logger, func(ctx context.Context, attempt int) error {
		callCount++
		return ErrNoRetry{expectedErr}
	})
	if !errors.Is(err, expectedErr) {
		t.Fatalf("expected ErrNoRetry's wrapped error %v, got: %v", expectedErr, err)
	}
	if callCount != 1 {
		t.Fatalf("expected function to be called exactly once, got %d calls", callCount)
	}
}

func TestDoWithRetryReturnsErrorOnContextCancellation(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())

	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	err := doWithRetry(ctx, logger, func(ctx context.Context, attempt int) error {
		return fmt.Errorf("transient error to trigger retry")
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got: %v", err)
	}
}

func TestDoWithRetryRetriesAndSucceeds(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)

	originalIntervals := retryIntervals
	retryIntervals = []time.Duration{10 * time.Millisecond}
	t.Cleanup(func() { retryIntervals = originalIntervals })

	attemptCount := 0
	err := doWithRetry(context.Background(), logger, func(ctx context.Context, attempt int) error {
		if attempt != attemptCount {
			t.Errorf("attempt = %d, want %d", attempt, attemptCount)
		}
		attemptCount++
		if attemptCount < 3 {
			return fmt.Errorf("transient error on attempt %d", attemptCount)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("expected nil error after successful retry, got: %v", err)
	}
	if attemptCount != 3 {
		t.Fatalf("expected 3 attempts, got %d", attemptCount)
	}
}

func TestDoWithRetryReturnsLastErrorOnExhaustion(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)

	originalIntervals := retryIntervals
	retryIntervals = []time.Duration{10 * time.Millisecond}
	t.Cleanup(func() { retryIntervals = originalIntervals })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	lastErr := fmt.Errorf("persistent ACME failure")
	var attempts int

	err := doWithRetry(ctx, logger, func(ctx context.Context, attempt int) error {
		attempts++
		if attempts >= 1 {
			cancel()
		}
		return lastErr
	})
	if err == nil {
		t.Fatal("doWithRetry returned nil after failures")
	}
}

func waitUntil(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

func TestRenewalBackoffSchedule(t *testing.T) {
	rb := newRenewalBackoff()
	const name = "renew_example.com"
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	if !rb.readyFor(name) {
		t.Fatal("expected a name with no recorded failure to be ready immediately")
	}
	if exhausted := rb.recordFailure(name, now); exhausted {
		t.Fatal("did not expect the retry budget to be exhausted after a single failure")
	}
	if rb.readyForAsOf(name, now) {
		t.Fatal("expected name to not be ready immediately after failure")
	}

	almostThere := now.Add(retryIntervals[0] - time.Millisecond)
	if rb.readyForAsOf(name, almostThere) {
		t.Fatal("expected name to still not be ready before scheduled retry time")
	}

	dueTime := now.Add(retryIntervals[0])
	if !rb.readyForAsOf(name, dueTime) {
		t.Fatal("expected name to be ready once scheduled retry time passed")
	}

	if exhausted := rb.recordFailure(name, dueTime); exhausted {
		t.Fatal("did not expect exhaustion after second failure")
	}
	secondDue := dueTime.Add(retryIntervals[1])
	if rb.readyForAsOf(name, secondDue.Add(-time.Millisecond)) {
		t.Fatal("expected backoff before second scheduled retry time")
	}
	if !rb.readyForAsOf(name, secondDue) {
		t.Fatal("expected ready at second scheduled retry time")
	}

	rb.recordFailure(name, secondDue)
	if rb.readyForAsOf(name, secondDue) {
		t.Fatal("expected backoff before clear")
	}
	rb.clear(name)
	if !rb.readyForAsOf(name, secondDue) {
		t.Fatal("expected immediately ready after clear")
	}

	start := now
	rb.recordFailure(name, start)
	if exhausted := rb.recordFailure(name, start.Add(maxRetryDuration)); !exhausted {
		t.Fatal("expected exhaustion once maxRetryDuration elapsed")
	}
	if !rb.readyForAsOf(name, start.Add(maxRetryDuration)) {
		t.Fatal("expected immediately ready again after exhaustion reset")
	}
}

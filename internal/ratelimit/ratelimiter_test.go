package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestRingBufferBasicAndIdempotentStop(t *testing.T) {
	rb := New(2, 100*time.Millisecond)
	defer rb.Stop()

	if err := rb.Wait(t.Context()); err != nil {
		t.Fatalf("first Wait: %v", err)
	}
	if err := rb.Wait(t.Context()); err != nil {
		t.Fatalf("second Wait: %v", err)
	}
	if rb.Allow() {
		t.Fatal("third Allow within window should be false")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if err := rb.Wait(ctx); err == nil {
		t.Fatal("Wait should respect context cancellation")
	}

	rb.SetMaxEvents(3)
	if got := rb.MaxEvents(); got != 3 {
		t.Fatalf("MaxEvents = %d, want 3", got)
	}
	rb.SetWindow(50 * time.Millisecond)
	if got := rb.Window(); got != 50*time.Millisecond {
		t.Fatalf("Window = %v, want 50ms", got)
	}

	// Stop must be idempotent.
	rb.Stop()
	rb.Stop()
}

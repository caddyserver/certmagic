package atomicfile

import (
	"os"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/windows"
)

func TestRetryRename(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tc := range []struct {
			err        error
			persistent bool
			wantCalls  int
		}{
			{windows.ERROR_ACCESS_DENIED, false, 2},
			{windows.ERROR_SHARING_VIOLATION, false, 2},
			{windows.ERROR_ACCESS_DENIED, true, 9},
			{windows.ERROR_PATH_NOT_FOUND, true, 1},
		} {
			failure := &os.LinkError{Op: "rename", Old: "temp", New: "key", Err: tc.err}
			calls := 0
			err := retryRename(func() error {
				calls++
				if calls == 1 || tc.persistent {
					return failure
				}
				return nil
			})
			var want error
			if tc.persistent {
				want = failure
			}
			if calls != tc.wantCalls || err != want {
				t.Errorf("%v (persistent=%t): got %d calls and %v, want %d and %v", tc.err, tc.persistent, calls, err, tc.wantCalls, want)
			}
		}
	})
}

package atomicfile

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func rename(from, to string) error {
	return retryRename(func() error { return os.Rename(from, to) })
}

// Windows can briefly deny replacement while another writer is renaming
// to the same destination. Retry only the final rename of the closed temp
// file, with at most 255 ms of backoff even for a permanent access denial.
func retryRename(attempt func() error) error {
	err := attempt()
	for delay := time.Millisecond; delay <= 128*time.Millisecond; delay *= 2 {
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			break
		}
		time.Sleep(delay)
		err = attempt()
	}
	return err
}

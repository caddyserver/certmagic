package atomicfile

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// ReadFile reads a file that may be replaced by other writers.
func ReadFile(name string) (data []byte, err error) {
	err = retry(func() error {
		data, err = os.ReadFile(name)
		return err
	})
	return data, err
}

func rename(from, to string) error {
	return retry(func() error { return os.Rename(from, to) })
}

// Windows can briefly deny replacing or reading a file while another writer
// is renaming to the same destination, or replacing it while it is being
// read. Retry only the final rename of the closed temp file and the read,
// with at most 255 ms of backoff even for a permanent access denial.
func retry(attempt func() error) error {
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

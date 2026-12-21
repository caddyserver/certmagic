//go:build !windows

package atomicfile

import "os"

// ReadFile reads a file that may be replaced by other writers.
func ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }

func rename(from, to string) error {
	return os.Rename(from, to)
}

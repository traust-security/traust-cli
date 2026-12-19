//go:build unix

package bootstrap

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openRegularNoFollow opens path read-only without following a final symlink.
func openRegularNoFollow(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlinked config %s: %w", path, err)
		}
		return nil, err
	}
	return f, nil
}

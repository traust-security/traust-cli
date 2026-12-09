//go:build !unix

package bootstrap

import (
	"fmt"
	"os"
)

func openRegularNoFollow(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlinked config %s", path)
	}
	return os.Open(path)
}

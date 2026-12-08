//go:build unix

package localstore

import (
	"errors"
	"os"
	"syscall"
)

// syncDir flushes a directory entry so a completed rename survives a crash.
// Without it, --delete-after-upload can remove the only source copy while the
// object's directory entry is still only in the page cache. Some filesystems do
// not support fsync on a directory; those are treated as best-effort rather than
// failing an upload that has already been renamed into place.
func syncDir(root *os.Root, dir string) error {
	if dir == "" {
		dir = "."
	}

	f, err := root.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	if err := f.Sync(); err != nil && !errors.Is(err, syscall.EINVAL) && !errors.Is(err, syscall.ENOTSUP) {
		return err
	}

	return nil
}

//go:build windows

package cache

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockExclusive takes a blocking exclusive lock on the lock file with
// LockFileEx, the Windows equivalent of flock(LOCK_EX). The previous no-op made
// two processes populate the same entry concurrently, which is exactly the
// corruption the lock exists to prevent (problems.md D7).
func lockExclusive(f *os.File) error {
	ol := new(windows.Overlapped)
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol); err != nil {
		return err
	}

	return nil
}

// tryLockExclusive takes the lock without blocking: ok=false means another
// holder has it right now.
func tryLockExclusive(f *os.File) (ok bool, err error) {
	ol := new(windows.Overlapped)

	err = windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0, ol,
	)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}

	return false, err
}

func unlockExclusive(f *os.File) error {
	ol := new(windows.Overlapped)

	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}

//go:build !linux && !darwin

package domain

import "io/fs"

// applyChangeInfo is a no-op where the platform does not expose an inode change
// time: identity then rests on size and mtime only.
func applyChangeInfo(fs.FileInfo, *FileVersion) {}

package domain

import "io/fs"

// VersionOf captures the identity of one on-disk version of a file. Size and
// mtime alone cannot tell a rewritten file from an unchanged one when a sync
// tool preserves timestamps, so the platform-specific part adds the inode change
// time and the file identity where the platform exposes them.
func VersionOf(fi fs.FileInfo) FileVersion {
	v := FileVersion{Size: fi.Size(), ModTime: fi.ModTime()}
	applyChangeInfo(fi, &v)

	return v
}

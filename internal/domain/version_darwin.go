//go:build darwin

package domain

import (
	"io/fs"
	"syscall"
	"time"
)

func applyChangeInfo(fi fs.FileInfo, v *FileVersion) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}

	v.ChangeTime = time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec)
	v.Inode = st.Ino
	v.Device = uint64(st.Dev)
}

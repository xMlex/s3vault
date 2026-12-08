//go:build linux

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

	v.ChangeTime = time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
	v.Inode = st.Ino
	v.Device = st.Dev
}

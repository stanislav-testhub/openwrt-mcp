//go:build !windows

package main

import (
	"os"
	"syscall"
)

// copyOwner gives the open file dst the owner and group of src, through the descriptor so a
// symlink cannot redirect it. A missing src (the first write) is not an error.
func copyOwner(src string, dst *os.File) {
	fi, err := os.Lstat(src)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = dst.Chown(int(st.Uid), int(st.Gid))
	}
}

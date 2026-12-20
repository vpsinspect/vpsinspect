//go:build unix

package facts

import (
	"os"
	"syscall"
)

// fileOwnerUID returns the numeric owner UID of info when available.
func fileOwnerUID(info os.FileInfo) (int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, false
	}
	return int(st.Uid), true
}

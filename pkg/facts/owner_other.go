//go:build !unix

package facts

import "os"

func fileOwnerUID(os.FileInfo) (int, bool) { return 0, false }

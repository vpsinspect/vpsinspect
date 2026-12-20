package facts

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// rootJoin resolves an absolute system path under root. An empty root or "/"
// means the live system.
func rootJoin(root, abs string) string {
	if root == "" || root == "/" {
		return abs
	}
	return filepath.Join(root, strings.TrimPrefix(abs, "/"))
}

// readSystemFile reads a fixed system file below root. Paths are always
// constructed by callers from constants and enumerated system directories.
func readSystemFile(root, abs string) ([]byte, error) {
	return os.ReadFile(rootJoin(root, abs)) //nolint:gosec // fixed system path under the inspected root
}

func isPermission(err error) bool {
	return errors.Is(err, fs.ErrPermission)
}

// runReadOnlyCommand runs an allowlisted read-only system binary with a hard
// timeout and a sanitized environment. Callers pass fixed absolute paths and
// constant arguments only.
func runReadOnlyCommand(timeout time.Duration, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // allowlisted absolute binary and constant args
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.Output()
}

package facts

import (
	"fmt"
	"os"
)

// Facts is a point-in-time read-only snapshot used by checks (v0.1 grows this).
type Facts struct {
	OS OSInfo `json:"os"`
}

// Collect reads local system facts. Today: /etc/os-release only.
func Collect() (Facts, error) {
	osInfo, err := loadOSRelease("/etc/os-release")
	if err != nil {
		osInfo, err = loadOSRelease("/usr/lib/os-release")
		if err != nil {
			return Facts{}, err
		}
	}
	return Facts{OS: osInfo}, nil
}

func loadOSRelease(path string) (OSInfo, error) {
	var (
		f   *os.File
		err error
	)
	switch path {
	case "/etc/os-release":
		f, err = os.Open("/etc/os-release") //nolint:gosec // fixed system path
	case "/usr/lib/os-release":
		f, err = os.Open("/usr/lib/os-release") //nolint:gosec // fixed system path
	default:
		return OSInfo{}, fmt.Errorf("unsupported os-release path %q", path)
	}
	if err != nil {
		return OSInfo{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()
	return parseOSRelease(f)
}
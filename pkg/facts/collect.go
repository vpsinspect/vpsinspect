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
	osInfo, err := readOSRelease("/etc/os-release")
	if err != nil {
		osInfo, err = readOSRelease("/usr/lib/os-release")
		if err != nil {
			return Facts{}, err
		}
	}
	return Facts{OS: osInfo}, nil
}

func readOSRelease(path string) (OSInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return OSInfo{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	return parseOSRelease(f)
}
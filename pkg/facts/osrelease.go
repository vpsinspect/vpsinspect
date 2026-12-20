package facts

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// OSInfo holds fields from /etc/os-release (or os-release fallbacks).
type OSInfo struct {
	ID         string `json:"id"`
	IDLike     string `json:"id_like,omitempty"`
	Name       string `json:"name,omitempty"`
	Version    string `json:"version,omitempty"`
	VersionID  string `json:"version_id,omitempty"`
	PrettyName string `json:"pretty_name,omitempty"`
}

// Summary returns a short human-readable OS line for terminal output.
func (o OSInfo) Summary() string {
	if o.PrettyName != "" {
		return o.PrettyName
	}
	if o.Name != "" && o.Version != "" {
		return o.Name + " " + o.Version
	}
	if o.ID != "" && o.VersionID != "" {
		return o.ID + " " + o.VersionID
	}
	if o.ID != "" {
		return o.ID
	}
	return "unknown OS"
}

func parseOSRelease(r io.Reader) (OSInfo, error) {
	var out OSInfo
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		val = strings.Trim(val, `"'`)
		switch key {
		case "ID":
			out.ID = val
		case "ID_LIKE":
			out.IDLike = val
		case "NAME":
			out.Name = val
		case "VERSION":
			out.Version = val
		case "VERSION_ID":
			out.VersionID = val
		case "PRETTY_NAME":
			out.PrettyName = val
		}
	}
	if err := sc.Err(); err != nil {
		return OSInfo{}, fmt.Errorf("read os-release: %w", err)
	}
	if out.ID == "" && out.PrettyName == "" {
		return OSInfo{}, fmt.Errorf("os-release: missing ID and PRETTY_NAME")
	}
	return out, nil
}

package facts

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// UpdatesFacts summarizes automatic OS security update configuration.
type UpdatesFacts struct {
	Manager         string   `json:"manager,omitempty"` // apt, dnf, or empty
	ConfigReadable  bool     `json:"config_readable"`
	PrivilegeDenied bool     `json:"privilege_denied,omitempty"`
	PeriodicUpdate  bool     `json:"periodic_update"`
	PeriodicUpgrade bool     `json:"periodic_upgrade"`
	SecurityUpdates bool     `json:"security_updates"`
	Timer           string   `json:"timer,omitempty"` // enabled, disabled, masked, static, absent, unknown
	RebootRequired  bool     `json:"reboot_required"`
	Notes           []string `json:"notes,omitempty"`
}

func updatesManager(osInfo OSInfo) string {
	id := strings.ToLower(osInfo.ID)
	like := strings.ToLower(osInfo.IDLike)
	switch id {
	case "ubuntu", "debian", "linuxmint", "pop":
		return "apt"
	case "rhel", "rocky", "almalinux", "centos", "fedora", "ol":
		return "dnf"
	}
	if strings.Contains(like, "debian") || strings.Contains(like, "ubuntu") {
		return "apt"
	}
	if strings.Contains(like, "rhel") || strings.Contains(like, "fedora") || strings.Contains(like, "centos") {
		return "dnf"
	}
	return ""
}

func collectUpdates(root string, osInfo OSInfo) UpdatesFacts {
	out := UpdatesFacts{
		Manager:        updatesManager(osInfo),
		ConfigReadable: true,
		Timer:          "unknown",
	}
	out.RebootRequired = fileExistsAny(root, []string{"/run/reboot-required", "/var/run/reboot-required"})
	switch out.Manager {
	case "apt":
		out = collectAPTUpdates(root, out)
	case "dnf":
		out = collectDNFUpdates(root, out)
	default:
		out.ConfigReadable = false
		out.Notes = append(out.Notes, "automatic update manager is not recognized for this distribution")
	}
	return out
}

func fileExistsAny(root string, paths []string) bool {
	for _, p := range paths {
		if st, err := os.Stat(rootJoin(root, p)); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

func collectAPTUpdates(root string, out UpdatesFacts) UpdatesFacts {
	dir := rootJoin(root, "/etc/apt/apt.conf.d")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if isPermission(err) {
			out.ConfigReadable = false
			out.PrivilegeDenied = true
			out.Notes = append(out.Notes, "APT configuration is not readable without root")
		} else {
			out.ConfigReadable = true
			out.Notes = append(out.Notes, "APT configuration directory not found")
		}
		out.Timer = aptTimerState(root)
		return out
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	all := map[string]string{}
	insecure := false
	for _, name := range names {
		data, readErr := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // enumerated APT config directory
		if readErr != nil {
			if isPermission(readErr) {
				insecure = true
			}
			continue
		}
		all[name] = string(data)
	}
	if insecure {
		out.ConfigReadable = false
		out.PrivilegeDenied = true
		out.Notes = append(out.Notes, "some APT configuration files are not readable without root")
	}
	parsed := parseAPTConf(all)
	out.PeriodicUpdate = parsed.periodicUpdate
	out.PeriodicUpgrade = parsed.periodicUpgrade
	out.SecurityUpdates = parsed.securityOrigins
	out.Timer = aptTimerState(root)
	return out
}

type aptConfResult struct {
	periodicUpdate  bool
	periodicUpgrade bool
	securityOrigins bool
}

// parseAPTConf evaluates relevant unattended-upgrades directives across
// apt.conf.d files in lexical order.
func parseAPTConf(files map[string]string) aptConfResult {
	var out aptConfResult
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		text := files[name]
		lines := strings.Split(text, "\n")
		inBlock := ""
		blockBuf := strings.Builder{}
		blockDepth := 0
		for _, raw := range lines {
			line := stripAptComment(raw)
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if inBlock != "" {
				blockBuf.WriteString(line)
				blockBuf.WriteByte('\n')
				blockDepth += strings.Count(line, "{") - strings.Count(line, "}")
				if blockDepth <= 0 {
					blockText := strings.ToLower(blockBuf.String())
					if strings.Contains(blockText, "security") {
						out.securityOrigins = true
					}
					inBlock = ""
					blockBuf.Reset()
				}
				continue
			}
			if idx := strings.Index(line, "{"); idx >= 0 {
				key := strings.TrimSpace(strings.TrimSuffix(line[:idx], ";"))
				if strings.Contains(strings.ToLower(key), "origins") || strings.Contains(strings.ToLower(key), "allowed-origins") {
					inBlock = key
					blockDepth = strings.Count(line, "{") - strings.Count(line, "}")
					blockBuf.Reset()
					blockBuf.WriteString(line[idx:])
					blockBuf.WriteByte('\n')
					if blockDepth <= 0 {
						blockText := strings.ToLower(blockBuf.String())
						if strings.Contains(blockText, "security") {
							out.securityOrigins = true
						}
						inBlock = ""
						blockBuf.Reset()
					}
				}
				continue
			}
			key, val, ok := strings.Cut(line, " ")
			if !ok {
				key, val, ok = strings.Cut(line, "\t")
				if !ok {
					continue
				}
			}
			key = strings.TrimSpace(strings.TrimSuffix(key, ";"))
			val = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(val), ";"))
			val = strings.Trim(val, `"'`)
			switch key {
			case "APT::Periodic::Update-Package-Lists":
				out.periodicUpdate = aptTruthy(val)
			case "APT::Periodic::Unattended-Upgrade":
				out.periodicUpgrade = aptTruthy(val)
			}
		}
	}
	return out
}

func stripAptComment(line string) string {
	inQuote := false
	for i := 0; i+1 < len(line); i++ {
		if line[i] == '"' && (i == 0 || line[i-1] != '\\') {
			inQuote = !inQuote
		}
		if !inQuote && line[i] == '/' && line[i+1] == '/' {
			return line[:i]
		}
	}
	if !inQuote {
		if idx := strings.Index(line, "#"); idx >= 0 {
			return line[:idx]
		}
	}
	return line
}

func aptTruthy(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v != "" && v != "0" && v != "false" && v != "no" && v != "off"
}

func aptTimerState(root string) string {
	return systemdUnitState(root, "apt-daily-upgrade.timer")
}

func systemdUnitState(root, unit string) string {
	if root != "/" {
		return "unknown"
	}
	bin := ""
	for _, p := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			bin = p
			break
		}
	}
	if bin == "" {
		return "unknown"
	}
	out, err := runReadOnlyCommand(2*time.Second, bin, "is-enabled", unit)
	state := strings.TrimSpace(string(out))
	if err != nil && state == "" {
		if exitErr, ok := err.(*exec.ExitError); ok {
			msg := strings.ToLower(string(exitErr.Stderr))
			if strings.Contains(msg, "no such file") || strings.Contains(msg, "not-found") {
				return "absent"
			}
		}
		return "unknown"
	}
	state = strings.ToLower(state)
	switch {
	case strings.HasPrefix(state, "enabled"):
		return "enabled"
	case strings.HasPrefix(state, "disabled"):
		return "disabled"
	case strings.HasPrefix(state, "masked"):
		return "masked"
	case strings.HasPrefix(state, "static"), strings.HasPrefix(state, "indirect"):
		return "static"
	case strings.Contains(state, "not-found"):
		return "absent"
	default:
		return "unknown"
	}
}

func collectDNFUpdates(root string, out UpdatesFacts) UpdatesFacts {
	data, err := readSystemFile(root, "/etc/dnf/automatic.conf")
	if err != nil {
		if isPermission(err) {
			out.ConfigReadable = false
			out.PrivilegeDenied = true
			out.Notes = append(out.Notes, "dnf-automatic configuration is not readable without root")
		} else {
			out.Notes = append(out.Notes, "dnf-automatic configuration not found")
		}
		out.Timer = systemdUnitState(root, "dnf-automatic.timer")
		return out
	}
	values := parseINI(string(data))
	out.PeriodicUpdate = true // dnf-automatic runs as a scheduled job by design
	out.PeriodicUpgrade = strings.EqualFold(values["apply_updates"], "yes") || strings.EqualFold(values["apply_updates"], "true")
	upgradeType := strings.ToLower(values["upgrade_type"])
	// dnf-automatic's default upgrade_type applies all available updates,
	// including security updates.
	out.SecurityUpdates = upgradeType == "security" || upgradeType == "default" || upgradeType == ""
	if out.SecurityUpdates && upgradeType != "security" {
		out.Notes = append(out.Notes, "dnf-automatic upgrade_type applies all updates, including security updates")
	}
	out.Timer = systemdUnitState(root, "dnf-automatic.timer")
	if out.Timer == "absent" || out.Timer == "unknown" {
		if alt := systemdUnitState(root, "dnf-automatic-install.timer"); alt != "absent" && alt != "unknown" {
			out.Timer = alt
		}
	}
	return out
}

func parseINI(text string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(key)] = strings.TrimSpace(val)
	}
	return out
}

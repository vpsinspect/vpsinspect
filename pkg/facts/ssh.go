package facts

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SSHFacts captures effective OpenSSH server settings and a key inventory.
type SSHFacts struct {
	Source          string            `json:"source,omitempty"` // "sshd -T" or "config-files"
	Available       bool              `json:"available"`
	ConfigReadable  bool              `json:"config_readable"`
	PrivilegeDenied bool              `json:"privilege_denied,omitempty"`
	Settings        map[string]string `json:"settings,omitempty"`
	AuthorizedKeys  []UserKeys        `json:"authorized_keys,omitempty"`
	Notes           []string          `json:"notes,omitempty"`
}

var sshTrackedKeys = []string{
	"passwordauthentication",
	"kbdinteractiveauthentication",
	"permitrootlogin",
	"permitemptypasswords",
	"pubkeyauthentication",
	"authorizedkeysfile",
	"authenticationmethods",
}

var sshDefaults = map[string]string{
	"passwordauthentication":       "yes",
	"kbdinteractiveauthentication": "yes",
	"permitrootlogin":              "prohibit-password",
	"permitemptypasswords":         "no",
	"pubkeyauthentication":         "yes",
	"authorizedkeysfile":           ".ssh/authorized_keys .ssh/authorized_keys2",
	"authenticationmethods":        "any",
}

func defaultSSHSettings() map[string]string {
	out := make(map[string]string, len(sshDefaults))
	for k, v := range sshDefaults {
		out[k] = v
	}
	return out
}

// parseSSHDConfig parses sshd_config and its Include files with OpenSSH's
// first-match-wins semantics. Directives inside Match blocks are ignored for
// the global effective view.
func parseSSHDConfig(root, mainPath string) (map[string]string, []string, error) {
	values := map[string]string{}
	seen := map[string]bool{}
	var files []string
	var walk func(abs string, depth int) error
	walk = func(abs string, depth int) error {
		if depth > 16 {
			return fmt.Errorf("sshd config include depth exceeded")
		}
		realPath := rootJoin(root, abs)
		if seen[realPath] {
			return nil
		}
		seen[realPath] = true
		data, err := os.ReadFile(realPath) //nolint:gosec // fixed system path or validated include
		if err != nil {
			return err
		}
		files = append(files, abs)
		inMatch := false
		for _, raw := range strings.Split(string(data), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, rest, ok := splitSSHDirective(line)
			if !ok {
				continue
			}
			lowerKey := strings.ToLower(key)
			if lowerKey == "match" {
				inMatch = true
				continue
			}
			if inMatch {
				continue
			}
			if lowerKey == "include" {
				for _, pattern := range strings.Fields(rest) {
					includePattern := pattern
					if !filepath.IsAbs(includePattern) {
						includePattern = filepath.Join("/etc/ssh", includePattern)
					}
					matches, globErr := filepath.Glob(rootJoin(root, includePattern))
					if globErr != nil {
						return fmt.Errorf("include %q: %w", pattern, globErr)
					}
					sort.Strings(matches)
					for _, m := range matches {
						rel := m
						if root != "" && root != "/" {
							if r, relErr := filepath.Rel(root, m); relErr == nil {
								rel = "/" + filepath.ToSlash(r)
							}
						}
						if err := walk(rel, depth+1); err != nil {
							if errors.Is(err, os.ErrNotExist) {
								continue // OpenSSH ignores missing Include files
							}
							return err
						}
					}
				}
				continue
			}
			if _, exists := values[lowerKey]; exists {
				continue // first match wins
			}
			values[lowerKey] = strings.TrimSpace(rest)
		}
		return nil
	}

	if err := walk(mainPath, 0); err != nil {
		return nil, files, err
	}
	settings := defaultSSHSettings()
	for _, key := range sshTrackedKeys {
		if v, ok := values[key]; ok {
			settings[key] = v
		}
	}
	// ChallengeResponseAuthentication is the legacy alias for
	// KbdInteractiveAuthentication. It only applies if the modern key is unset.
	if _, setModern := values["kbdinteractiveauthentication"]; !setModern {
		if v, ok := values["challengeresponseauthentication"]; ok {
			settings["kbdinteractiveauthentication"] = v
		}
	}
	return settings, files, nil
}

func splitSSHDirective(line string) (key, rest string, ok bool) {
	idx := strings.IndexAny(line, " \t=")
	if idx < 0 {
		return "", "", false
	}
	key = strings.TrimSpace(line[:idx])
	rest = strings.TrimSpace(line[idx:])
	rest = strings.TrimLeft(rest, " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimSpace(rest[1:])
	}
	if key == "" || rest == "" {
		return "", "", false
	}
	return key, rest, true
}

func sshdBinary() string {
	for _, p := range []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func effectiveSSHDViaCommand() (map[string]string, bool) {
	bin := sshdBinary()
	if bin == "" {
		return nil, false
	}
	// sshd -T needs privileges to read host keys on some systems. Only try it
	// when running as root; otherwise the config parser handles the fallback.
	if os.Geteuid() != 0 {
		return nil, false
	}
	out, err := runReadOnlyCommand(3*time.Second, bin, "-T")
	if err != nil {
		return nil, false
	}
	all := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			all[strings.ToLower(fields[0])] = strings.Join(fields[1:], " ")
		}
	}
	if len(all) == 0 {
		return nil, false
	}
	settings := defaultSSHSettings()
	for _, key := range sshTrackedKeys {
		if v, ok := all[key]; ok && v != "" {
			settings[key] = v
		}
	}
	return settings, true
}

func collectSSH(root string, accounts []userAccount) SSHFacts {
	out := SSHFacts{Settings: map[string]string{}}
	var settings map[string]string
	var usedCommand bool
	if root == "/" {
		settings, usedCommand = effectiveSSHDViaCommand()
	}
	if usedCommand {
		out.Source = "sshd -T"
		out.Available = true
		out.ConfigReadable = true
		out.Settings = settings
	} else {
		var files []string
		var err error
		settings, files, err = parseSSHDConfig(root, "/etc/ssh/sshd_config")
		if err != nil {
			if isPermission(err) {
				out.PrivilegeDenied = true
				out.Notes = append(out.Notes, "sshd configuration is not readable without root")
			} else if errors.Is(err, os.ErrNotExist) {
				out.Notes = append(out.Notes, "sshd configuration not found")
			} else {
				out.Notes = append(out.Notes, "cannot parse sshd configuration")
			}
			out.Available = false
			out.ConfigReadable = false
			return out
		}
		out.Source = "config-files"
		out.Available = true
		out.ConfigReadable = true
		out.Settings = settings
		if len(files) > 0 {
			out.Notes = append(out.Notes, fmt.Sprintf("effective settings parsed from %d config file(s)", len(files)))
		}
	}
	out.AuthorizedKeys = collectAuthorizedKeys(root, accounts, out.Settings["authorizedkeysfile"])
	sort.Slice(out.AuthorizedKeys, func(i, j int) bool {
		return out.AuthorizedKeys[i].User < out.AuthorizedKeys[j].User
	})
	return out
}

func collectAuthorizedKeys(root string, accounts []userAccount, keysFileSetting string) []UserKeys {
	var out []UserKeys
	patterns := strings.Fields(keysFileSetting)
	if len(patterns) == 0 {
		patterns = strings.Fields(sshDefaults["authorizedkeysfile"])
	}
	if len(patterns) == 1 && strings.EqualFold(patterns[0], "none") {
		return nil // OpenSSH disables authorized_keys lookup
	}
	for _, acct := range accounts {
		if !acct.Login {
			continue
		}
		if acct.UID != 0 && !acct.Sudo && (acct.UID < 1000 || acct.UID >= 65534) {
			continue
		}
		uk := UserKeys{User: acct.Name, Admin: acct.Sudo || acct.UID == 0, Login: true}
		for _, pattern := range patterns {
			path := expandAuthorizedKeysPattern(pattern, acct)
			if path == "" {
				continue
			}
			full := path
			if !filepath.IsAbs(full) {
				full = filepath.Join(acct.Home, full)
			}
			full = rootJoin(root, full)
			st, err := os.Stat(full)
			if err != nil {
				if isPermission(err) {
					uk.Unreadable = true
				}
				continue
			}
			if st.IsDir() {
				continue
			}
			uk.Files++
			if st.Mode().Perm()&0o022 != 0 {
				uk.InsecurePerms = true
			}
			if uid, ok := fileOwnerUID(st); ok && uid != 0 && uid != acct.UID {
				uk.InsecurePerms = true
			}
			// OpenSSH StrictModes also refuses group/world-writable or
			// foreign-owned parent directories such as ~/.ssh.
			if dirInfo, dirErr := os.Stat(filepath.Dir(full)); dirErr == nil && dirInfo.IsDir() {
				if dirInfo.Mode().Perm()&0o022 != 0 {
					uk.InsecurePerms = true
				}
				if uid, ok := fileOwnerUID(dirInfo); ok && uid != 0 && uid != acct.UID {
					uk.InsecurePerms = true
				}
			} else if dirErr != nil && isPermission(dirErr) {
				uk.Unreadable = true
			}
			data, err := os.ReadFile(full) //nolint:gosec // fixed per-user authorized_keys path
			if err != nil {
				if isPermission(err) {
					uk.Unreadable = true
				}
				continue
			}
			uk.Keys += countValidAuthorizedKeys(string(data))
		}
		if uk.Keys > 0 || uk.Files > 0 || uk.Unreadable {
			out = append(out, uk)
		}
	}
	return out
}

func expandAuthorizedKeysPattern(pattern string, acct userAccount) string {
	if pattern == "" {
		return ""
	}
	out := strings.ReplaceAll(pattern, "%%", "\x00")
	out = strings.ReplaceAll(out, "%h", acct.Home)
	out = strings.ReplaceAll(out, "%u", acct.Name)
	out = strings.ReplaceAll(out, "%U", strconv.Itoa(acct.UID))
	if strings.Contains(out, "%") {
		return "" // unsupported token, skip conservatively
	}
	return strings.ReplaceAll(out, "\x00", "%")
}

var validKeyTypes = map[string]bool{
	"ssh-ed25519":                              true,
	"ssh-rsa":                                  true,
	"ssh-dss":                                  true,
	"ecdsa-sha2-nistp256":                      true,
	"ecdsa-sha2-nistp384":                      true,
	"ecdsa-sha2-nistp521":                      true,
	"sk-ssh-ed25519@openssh.com":               true,
	"sk-ecdsa-sha2-nistp256@openssh.com":       true,
	"ssh-ed25519-cert-v01@openssh.com":         true,
	"ssh-rsa-cert-v01@openssh.com":             true,
	"ecdsa-sha2-nistp256-cert-v01@openssh.com": true,
	"ecdsa-sha2-nistp384-cert-v01@openssh.com": true,
	"ecdsa-sha2-nistp521-cert-v01@openssh.com": true,
}

// countValidAuthorizedKeys counts non-comment lines that contain a known key
// type token followed by a base64-encoded blob whose embedded key type
// matches. Options before the key type are tolerated; key content is never
// returned or logged.
func countValidAuthorizedKeys(text string) int {
	count := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			keyType := fields[i]
			if !validKeyTypes[keyType] {
				continue
			}
			if validAuthorizedKeyBlob(keyType, fields[i+1]) {
				count++
			}
			break
		}
	}
	return count
}

func validAuthorizedKeyBlob(keyType, encoded string) bool {
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(blob) < 4 {
		return false
	}
	typeLen := int(binary.BigEndian.Uint32(blob[:4]))
	if typeLen <= 0 || typeLen > len(blob)-4 {
		return false
	}
	return string(blob[4:4+typeLen]) == keyType
}

package facts

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func testAuthorizedKeyLine(keyType, comment string) string {
	typeBytes := []byte(keyType)
	blob := make([]byte, 4+len(typeBytes)+8)
	binary.BigEndian.PutUint32(blob[:4], uint32(len(typeBytes))) //nolint:gosec // test helper: key type names are short constants
	copy(blob[4:], typeBytes)
	copy(blob[4+len(typeBytes):], []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08})
	line := keyType + " " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}
	return line
}

func TestCountValidAuthorizedKeys(t *testing.T) {
	ed := testAuthorizedKeyLine("ssh-ed25519", "alice@example")
	rsa := testAuthorizedKeyLine("ssh-rsa", "bob@example")
	edBlob := strings.Fields(ed)[1]
	text := "# comment\n\n" + ed + "\n" +
		`from="10.0.0.0/8",no-pty ` + rsa + "\n" +
		"ssh-ed25519 !notbase64! bad\n" +
		"ssh-rsa " + edBlob + " mismatched-type\n" +
		"ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 99}) + " short\n" +
		"not a key\n"
	if got := countValidAuthorizedKeys(text); got != 2 {
		t.Fatalf("got %d valid keys, want 2", got)
	}
	if got := countValidAuthorizedKeys(rsa + "\n" + "ssh-rsa " + edBlob); got != 1 {
		t.Fatalf("got %d valid keys, want 1", got)
	}
}

func TestParseSSHDConfigIncludeAndFirstMatch(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/ssh/sshd_config", `Include /etc/ssh/sshd_config.d/*.conf
Include /etc/ssh/does-not-exist.conf
PasswordAuthentication yes
PermitRootLogin yes
X11Forwarding no
Match User bob
  PasswordAuthentication yes
  AllowTcpForwarding no
`, 0o600)
	writeRootFile(t, root, "/etc/ssh/sshd_config.d/00-hardening.conf", `PasswordAuthentication=no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
`, 0o600)
	settings, files, err := parseSSHDConfig(root, "/etc/ssh/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("files: %+v", files)
	}
	if settings["passwordauthentication"] != "no" {
		t.Fatalf("first-match-wins failed: %+v", settings)
	}
	if settings["kbdinteractiveauthentication"] != "no" {
		t.Fatalf("equals syntax not parsed: %+v", settings)
	}
	if settings["permitrootlogin"] != "prohibit-password" {
		t.Fatalf("permitrootlogin: %+v", settings)
	}
	if _, ok := settings["x11forwarding"]; ok {
		t.Fatalf("untracked keyword should not be returned: %+v", settings)
	}
}

func TestParseSSHDConfigLegacyAliasAndDefaults(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/ssh/sshd_config", "ChallengeResponseAuthentication no\n", 0o600)
	settings, _, err := parseSSHDConfig(root, "/etc/ssh/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if settings["kbdinteractiveauthentication"] != "no" {
		t.Fatalf("legacy alias not applied: %+v", settings)
	}
	if settings["passwordauthentication"] != "yes" || settings["permitrootlogin"] != "prohibit-password" {
		t.Fatalf("unexpected defaults: %+v", settings)
	}

	root2 := t.TempDir()
	writeRootFile(t, root2, "/etc/ssh/sshd_config", "KbdInteractiveAuthentication yes\nChallengeResponseAuthentication no\n", 0o600)
	settings, _, err = parseSSHDConfig(root2, "/etc/ssh/sshd_config")
	if err != nil {
		t.Fatal(err)
	}
	if settings["kbdinteractiveauthentication"] != "yes" {
		t.Fatalf("modern keyword should win over alias: %+v", settings)
	}
}

func TestParseSSHDConfigMissingFile(t *testing.T) {
	if _, _, err := parseSSHDConfig(t.TempDir(), "/etc/ssh/sshd_config"); err == nil {
		t.Fatal("expected error for missing sshd_config")
	}
}

func TestCollectSSHAndAuthorizedKeys(t *testing.T) {
	euid := os.Geteuid()
	root := t.TempDir()
	writeRootFile(t, root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"+
		"alice:x:"+itoa(euid)+":"+itoa(euid)+":Alice:/home/alice:/bin/bash\n", 0o644)
	writeRootFile(t, root, "/etc/group", "sudo:x:27:alice\n", 0o644)
	writeRootFile(t, root, "/etc/ssh/sshd_config", "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\nPubkeyAuthentication yes\n", 0o600)
	keyLine := testAuthorizedKeyLine("ssh-ed25519", "alice@test") + "\n"
	writeRootFile(t, root, "/home/alice/.ssh/authorized_keys", keyLine, 0o600)

	_, accounts := collectUsers(root)
	ssh := collectSSH(root, accounts)
	if !ssh.Available || !ssh.ConfigReadable || ssh.Source != "config-files" {
		t.Fatalf("unexpected ssh facts: %+v", ssh)
	}
	if ssh.Settings["passwordauthentication"] != "no" || ssh.Settings["permitrootlogin"] != "no" {
		t.Fatalf("unexpected settings: %+v", ssh.Settings)
	}
	if len(ssh.AuthorizedKeys) != 1 {
		t.Fatalf("authorized keys: %+v", ssh.AuthorizedKeys)
	}
	uk := ssh.AuthorizedKeys[0]
	if uk.User != "alice" || uk.Keys != 1 || uk.Files != 1 || uk.InsecurePerms || uk.Unreadable {
		t.Fatalf("unexpected user keys: %+v", uk)
	}

	// Group/world-writable ~/.ssh is flagged.
	sshDir := filepath.Join(root, "home", "alice", ".ssh")
	if err := os.Chmod(sshDir, 0o777); err != nil { //nolint:gosec // fixture intentionally makes ~/.ssh insecure
		t.Fatal(err)
	}
	ssh = collectSSH(root, accounts)
	if len(ssh.AuthorizedKeys) != 1 || !ssh.AuthorizedKeys[0].InsecurePerms {
		t.Fatalf("expected insecure permissions flag: %+v", ssh.AuthorizedKeys)
	}
	if err := os.Chmod(sshDir, 0o700); err != nil { //nolint:gosec // restore fixture directory permissions
		t.Fatal(err)
	}

	// AuthorizedKeysFile none disables lookup.
	if got := collectAuthorizedKeys(root, accounts, "none"); len(got) != 0 {
		t.Fatalf("AuthorizedKeysFile none should return no keys: %+v", got)
	}

	// Unsupported token is skipped conservatively.
	acct := accounts[1]
	if got := expandAuthorizedKeysPattern("%h/.ssh/%u_%U_%%", acct); got != "/home/alice/.ssh/alice_"+itoa(euid)+"_%" {
		t.Fatalf("pattern expansion: %q", got)
	}
	if got := expandAuthorizedKeysPattern("%h/.ssh/%t", acct); got != "" {
		t.Fatalf("unsupported token should return empty, got %q", got)
	}
}

func TestCollectAuthorizedKeysOwnershipMismatch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root-owned fixture files are accepted by StrictModes ownership rules")
	}
	euid := os.Geteuid()
	root := t.TempDir()
	writeRootFile(t, root, "/etc/passwd", "bob:x:"+itoa(euid+1)+":"+itoa(euid+1)+":Bob:/home/bob:/bin/bash\n", 0o644)
	writeRootFile(t, root, "/etc/group", "sudo:x:27:bob\n", 0o644)
	writeRootFile(t, root, "/home/bob/.ssh/authorized_keys", testAuthorizedKeyLine("ssh-ed25519", "")+"\n", 0o600)
	_, accounts := collectUsers(root)
	got := collectAuthorizedKeys(root, accounts, ".ssh/authorized_keys")
	if len(got) != 1 || !got[0].InsecurePerms {
		t.Fatalf("foreign-owned authorized_keys should be flagged: %+v", got)
	}
}

func TestCollectAuthorizedKeysCustomPath(t *testing.T) {
	euid := os.Geteuid()
	root := t.TempDir()
	writeRootFile(t, root, "/etc/passwd", "alice:x:"+itoa(euid)+":"+itoa(euid)+":Alice:/home/alice:/bin/bash\n", 0o644)
	writeRootFile(t, root, "/etc/group", "sudo:x:27:alice\n", 0o644)
	writeRootFile(t, root, "/home/alice/.ssh/keys/alice", testAuthorizedKeyLine("ssh-ed25519", "")+"\n", 0o600)
	_, accounts := collectUsers(root)
	got := collectAuthorizedKeys(root, accounts, "%h/.ssh/keys/%u")
	if len(got) != 1 || got[0].Keys != 1 {
		t.Fatalf("custom AuthorizedKeysFile path not collected: %+v", got)
	}
}

func itoa(n int) string {
	return strconv.Itoa(n)
}

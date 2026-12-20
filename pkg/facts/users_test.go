package facts

import (
	"testing"
)

func TestParsePasswd(t *testing.T) {
	text := `root:x:0:0:root:/root:/bin/bash
alice:x:1000:1000:Alice:/home/alice:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
svc:x:999:999:svc:/var/lib/svc:/usr/sbin/nologin
bad:x:notanumber:0:x:/home/bad:/bin/sh
# comment
short:x:1001
`
	accounts := parsePasswd(text)
	if len(accounts) != 4 {
		t.Fatalf("got %d accounts, want 4: %+v", len(accounts), accounts)
	}
	if !accounts[0].Login || !accounts[1].Login {
		t.Fatalf("root and alice should be login accounts")
	}
	if accounts[2].Login || accounts[3].Login {
		t.Fatalf("nologin shells must not be login accounts")
	}
	if accounts[1].UID != 1000 || accounts[1].Home != "/home/alice" {
		t.Fatalf("unexpected alice: %+v", accounts[1])
	}
}

func TestParseGroupMembers(t *testing.T) {
	groups := parseGroupMembers("sudo:x:27:alice,bob\nwheel:x:10:\nempty:x:99\nmalformed:x:1\n")
	if got := groups["sudo"]; len(got) != 2 || got[0] != "alice" || got[1] != "bob" {
		t.Fatalf("sudo members: %+v", got)
	}
	if got, ok := groups["wheel"]; !ok || len(got) != 0 {
		t.Fatalf("wheel members: %+v ok=%v", got, ok)
	}
	if _, ok := groups["malformed"]; ok {
		t.Fatal("malformed group line should be ignored")
	}
}

func TestParseSudoers(t *testing.T) {
	text := `# comment
Defaults env_reset
Cmnd_Alias RESTART = /bin/systemctl restart nginx
alice ALL=(ALL:ALL) ALL
bob,carol ALL=(ALL) NOPASSWD:ALL # inline comment
%wheel ALL=(ALL) ALL
%sudo ALL=(ALL:ALL) ALL
#includedir /etc/sudoers.d
`
	users, groups := parseSudoers(text)
	wantUsers := map[string]bool{"alice": true, "bob": true, "carol": true}
	if len(users) != 3 {
		t.Fatalf("users: %+v", users)
	}
	for _, u := range users {
		if !wantUsers[u] {
			t.Fatalf("unexpected user %q in %+v", u, users)
		}
	}
	if len(groups) != 2 || groups[0] != "wheel" || groups[1] != "sudo" {
		t.Fatalf("groups: %+v", groups)
	}
}

func TestCollectUsers(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/passwd", `root:x:0:0:root:/root:/bin/bash
alice:x:1000:1000:Alice:/home/alice:/bin/bash
bob:x:1001:1001:Bob:/home/bob:/bin/bash
carol:x:1002:1002:Carol:/home/carol:/bin/bash
dave:x:1003:1003:Dave:/home/dave:/bin/bash
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`, 0o644)
	writeRootFile(t, root, "/etc/group", `sudo:x:27:alice
wheel:x:10:
`, 0o644)
	writeRootFile(t, root, "/etc/sudoers", `#includedir /etc/sudoers.d
bob ALL=(ALL) NOPASSWD:ALL
`, 0o440)
	writeRootFile(t, root, "/etc/sudoers.d/10-carol", "carol ALL=(ALL) ALL\n", 0o440)
	writeRootFile(t, root, "/etc/sudoers.d/dave.conf", "dave ALL=(ALL) ALL\n", 0o440) // names with '.' are skipped like sudo does

	f, accounts := collectUsers(root)
	if !f.Readable {
		t.Fatalf("users should be readable: %+v", f)
	}
	want := map[string]bool{"alice": true, "bob": true, "carol": true}
	if f.SudoersUnreadable {
		t.Fatalf("sudoers should be readable in fixture")
	}
	got := map[string]bool{}
	for _, u := range f.SudoUsers {
		got[u] = true
	}
	for name := range want {
		if !got[name] {
			t.Fatalf("missing sudo user %q in %+v", name, f.SudoUsers)
		}
	}
	if got["root"] || got["dave"] || got["nobody"] {
		t.Fatalf("unexpected sudo users: %+v", f.SudoUsers)
	}
	for _, acct := range accounts {
		if acct.Name == "alice" && !acct.Sudo {
			t.Fatal("alice should be marked sudo via sudo group")
		}
	}
}

func TestCollectUsersMissingPasswd(t *testing.T) {
	f, accounts := collectUsers(t.TempDir())
	if f.Readable || accounts != nil {
		t.Fatalf("expected unreadable users facts, got %+v %+v", f, accounts)
	}
}

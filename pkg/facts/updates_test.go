package facts

import "testing"

func TestUpdatesManager(t *testing.T) {
	cases := map[string]string{
		"ubuntu":    "apt",
		"debian":    "apt",
		"linuxmint": "apt",
		"rocky":     "dnf",
		"rhel":      "dnf",
		"almalinux": "dnf",
		"fedora":    "dnf",
		"arch":      "",
	}
	for id, want := range cases {
		if got := updatesManager(OSInfo{ID: id}); got != want {
			t.Errorf("%s: got %q want %q", id, got, want)
		}
	}
	if got := updatesManager(OSInfo{ID: "custom", IDLike: "ubuntu debian"}); got != "apt" {
		t.Errorf("ID_LIKE apt: %q", got)
	}
	if got := updatesManager(OSInfo{ID: "custom", IDLike: "rhel fedora"}); got != "dnf" {
		t.Errorf("ID_LIKE dnf: %q", got)
	}
}

func TestParseAPTConf(t *testing.T) {
	files := map[string]string{
		"20auto-upgrades": `APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
`,
		"50unattended-upgrades": `Unattended-Upgrade::Origins-Pattern {
  "origin=Debian,codename=${distro_codename}-security";
  "origin=Debian,codename=${distro_codename}";
};
`,
		"99-comment": `// APT::Periodic::Unattended-Upgrade "0";
# APT::Periodic::Update-Package-Lists "0";
`,
	}
	got := parseAPTConf(files)
	if !got.periodicUpdate || !got.periodicUpgrade || !got.securityOrigins {
		t.Fatalf("unexpected parse: %+v", got)
	}

	// Later files override earlier values in lexical order.
	files["zz-override"] = `APT::Periodic::Unattended-Upgrade "0";` + "\n"
	got = parseAPTConf(files)
	if got.periodicUpgrade {
		t.Fatalf("later override should disable upgrades: %+v", got)
	}

	commentOnly := parseAPTConf(map[string]string{
		"50unattended-upgrades": `Unattended-Upgrade::Allowed-Origins {
  // "origin=Ubuntu,suite=${distro_codename}-security";
  "origin=Ubuntu,suite=${distro_codename}-updates";
};
`,
	})
	if commentOnly.securityOrigins {
		t.Fatalf("commented security origin must not count: %+v", commentOnly)
	}

	inlineBlock := parseAPTConf(map[string]string{
		"50unattended-upgrades": `Unattended-Upgrade::Origins-Pattern { "origin=Ubuntu,suite=${distro_codename}-security"; };` + "\n",
	})
	if !inlineBlock.securityOrigins {
		t.Fatalf("single-line origins block should count security: %+v", inlineBlock)
	}

	falseValues := parseAPTConf(map[string]string{
		"20auto-upgrades": `APT::Periodic::Update-Package-Lists "0";
APT::Periodic::Unattended-Upgrade "false";
`,
	})
	if falseValues.periodicUpdate || falseValues.periodicUpgrade {
		t.Fatalf("zero/false values: %+v", falseValues)
	}
}

func TestCollectUpdatesAPTFixture(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n", 0o644)
	writeRootFile(t, root, "/etc/apt/apt.conf.d/50unattended-upgrades", "Unattended-Upgrade::Origins-Pattern {\n  \"origin=Ubuntu,suite=${distro_codename}-security\";\n};\n", 0o644)
	writeRootFile(t, root, "/run/reboot-required", "", 0o600)
	f := collectUpdates(root, OSInfo{ID: "ubuntu", IDLike: "debian"})
	if f.Manager != "apt" || !f.ConfigReadable || !f.PeriodicUpdate || !f.PeriodicUpgrade || !f.SecurityUpdates || !f.RebootRequired {
		t.Fatalf("unexpected updates facts: %+v", f)
	}
	if f.Timer != "unknown" {
		t.Fatalf("timer should be unknown for a fixture root, got %q", f.Timer)
	}

	missing := collectUpdates(t.TempDir(), OSInfo{ID: "debian"})
	if missing.Manager != "apt" || !missing.ConfigReadable || missing.PeriodicUpgrade || len(missing.Notes) == 0 {
		t.Fatalf("missing APT config: %+v", missing)
	}
}

func TestCollectUpdatesDNFFixture(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "/etc/dnf/automatic.conf", "[commands]\nupgrade_type = security\napply_updates = yes\n", 0o644)
	f := collectUpdates(root, OSInfo{ID: "rocky", IDLike: "rhel"})
	if f.Manager != "dnf" || !f.ConfigReadable || !f.PeriodicUpdate || !f.PeriodicUpgrade || !f.SecurityUpdates {
		t.Fatalf("unexpected dnf facts: %+v", f)
	}

	root2 := t.TempDir()
	writeRootFile(t, root2, "/etc/dnf/automatic.conf", "[commands]\nupgrade_type = default\napply_updates = yes\n", 0o644)
	f = collectUpdates(root2, OSInfo{ID: "fedora"})
	if !f.SecurityUpdates || len(f.Notes) == 0 {
		t.Fatalf("dnf default upgrade_type includes security updates: %+v", f)
	}

	missing := collectUpdates(t.TempDir(), OSInfo{ID: "almalinux"})
	if !missing.ConfigReadable || missing.PeriodicUpgrade || len(missing.Notes) == 0 {
		t.Fatalf("missing dnf config: %+v", missing)
	}

	unknown := collectUpdates(t.TempDir(), OSInfo{ID: "arch"})
	if unknown.ConfigReadable || unknown.Manager != "" || len(unknown.Notes) == 0 {
		t.Fatalf("unknown manager: %+v", unknown)
	}
}

func TestParseINI(t *testing.T) {
	got := parseINI("[commands]\n# c\n; c2\nupgrade_type = security\napply_updates=yes\nbadline\n")
	if got["upgrade_type"] != "security" || got["apply_updates"] != "yes" || len(got) != 2 {
		t.Fatalf("parseINI: %+v", got)
	}
}

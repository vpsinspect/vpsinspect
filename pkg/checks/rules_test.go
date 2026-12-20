package checks

import (
	"strings"
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func TestRunAccounts(t *testing.T) {
	if r := runAccounts(goodFacts()); r.Status != StatusPass {
		t.Fatalf("pass: %+v", r)
	}
	f := goodFacts()
	f.Users.SudoUsers = nil
	if r := runAccounts(f); r.Status != StatusFail {
		t.Fatalf("no sudo users: %+v", r)
	}
	f.Users.SudoersUnreadable = true
	if r := runAccounts(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("unreadable sudoers: %+v", r)
	}
	f = goodFacts()
	f.Users.Readable = false
	f.Users.Notes = []string{"cannot read /etc/passwd"}
	if r := runAccounts(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("unreadable passwd: %+v", r)
	}
}

func TestRunSSHPasswordAuth(t *testing.T) {
	if r := runSSHPasswordAuth(goodFacts()); r.Status != StatusPass {
		t.Fatalf("pass: %+v", r)
	}
	f := goodFacts()
	setSSH(&f, "passwordauthentication", "yes")
	if r := runSSHPasswordAuth(f); r.Status != StatusFail {
		t.Fatalf("password yes: %+v", r)
	}
	f = goodFacts()
	setSSH(&f, "kbdinteractiveauthentication", "yes")
	if r := runSSHPasswordAuth(f); r.Status != StatusWarn {
		t.Fatalf("kbd yes: %+v", r)
	}
	f = goodFacts()
	setSSH(&f, "kbdinteractiveauthentication", "")
	if r := runSSHPasswordAuth(f); r.Status != StatusWarn {
		t.Fatalf("kbd missing: %+v", r)
	}
	f = goodFacts()
	setSSH(&f, "passwordauthentication", "")
	if r := runSSHPasswordAuth(f); r.Status != StatusUnknown {
		t.Fatalf("password missing: %+v", r)
	}
	f = goodFacts()
	f.SSH.Available = false
	f.SSH.ConfigReadable = false
	f.SSH.PrivilegeDenied = true
	if r := runSSHPasswordAuth(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("privilege denied: %+v", r)
	}
	f.SSH.PrivilegeDenied = false
	if r := runSSHPasswordAuth(f); r.Status != StatusUnknown {
		t.Fatalf("ssh unavailable: %+v", r)
	}
}

func TestRunSSHRootLogin(t *testing.T) {
	if r := runSSHRootLogin(goodFacts()); r.Status != StatusPass {
		t.Fatalf("pass: %+v", r)
	}
	f := goodFacts()
	setSSH(&f, "permitrootlogin", "yes")
	if r := runSSHRootLogin(f); r.Status != StatusFail {
		t.Fatalf("yes: %+v", r)
	}
	for _, val := range []string{"prohibit-password", "without-password", "forced-commands-only"} {
		f = goodFacts()
		setSSH(&f, "permitrootlogin", val)
		if r := runSSHRootLogin(f); r.Status != StatusWarn {
			t.Fatalf("%s: %+v", val, r)
		}
	}
	f = goodFacts()
	setSSH(&f, "permitrootlogin", "weird")
	if r := runSSHRootLogin(f); r.Status != StatusUnknown {
		t.Fatalf("unknown value: %+v", r)
	}
	f = goodFacts()
	setSSH(&f, "permitrootlogin", "")
	if r := runSSHRootLogin(f); r.Status != StatusUnknown {
		t.Fatalf("missing setting: %+v", r)
	}
}

func TestRunSSHPublicKey(t *testing.T) {
	if r := runSSHPublicKey(goodFacts()); r.Status != StatusPass {
		t.Fatalf("pass: %+v", r)
	}
	f := goodFacts()
	setSSH(&f, "pubkeyauthentication", "no")
	if r := runSSHPublicKey(f); r.Status != StatusFail {
		t.Fatalf("pubkey disabled: %+v", r)
	}
	f = goodFacts()
	setSSH(&f, "pubkeyauthentication", "")
	if r := runSSHPublicKey(f); r.Status != StatusUnknown {
		t.Fatalf("pubkey missing: %+v", r)
	}
	f = goodFacts()
	f.SSH.AuthorizedKeys = nil
	if r := runSSHPublicKey(f); r.Status != StatusFail {
		t.Fatalf("no keys: %+v", r)
	}
	f.SSH.AuthorizedKeys = []facts.UserKeys{{User: "root", Admin: true, Login: true, Keys: 1, Files: 1}}
	if r := runSSHPublicKey(f); r.Status != StatusWarn {
		t.Fatalf("root only key: %+v", r)
	}
	f = goodFacts()
	f.SSH.AuthorizedKeys[0].InsecurePerms = true
	if r := runSSHPublicKey(f); r.Status != StatusWarn {
		t.Fatalf("insecure perms: %+v", r)
	}
	f = goodFacts()
	f.SSH.AuthorizedKeys = []facts.UserKeys{{User: "alice", Admin: true, Login: true, Unreadable: true}}
	if r := runSSHPublicKey(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("unreadable keys: %+v", r)
	}
}

func TestRunFirewallDefaultDeny(t *testing.T) {
	if r := runFirewallDefaultDeny(goodFacts()); r.Status != StatusPass {
		t.Fatalf("pass: %+v", r)
	}
	f := goodFacts()
	f.Firewall.Status = facts.FirewallInactive
	if r := runFirewallDefaultDeny(f); r.Status != StatusFail {
		t.Fatalf("inactive: %+v", r)
	}
	f.Firewall.Status = facts.FirewallUnreadable
	if r := runFirewallDefaultDeny(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("unreadable: %+v", r)
	}
	f.Firewall.Status = facts.FirewallUnknown
	if r := runFirewallDefaultDeny(f); r.Status != StatusUnknown {
		t.Fatalf("unknown status: %+v", r)
	}
	f = goodFacts()
	f.Firewall.DefaultInputV4 = "accept"
	if r := runFirewallDefaultDeny(f); r.Status != StatusFail {
		t.Fatalf("v4 accept: %+v", r)
	}
	f = goodFacts()
	f.Firewall.DefaultInputV6 = "accept"
	if r := runFirewallDefaultDeny(f); r.Status != StatusFail {
		t.Fatalf("v6 accept: %+v", r)
	}
	f.Firewall.DefaultInputV6 = "unknown"
	if r := runFirewallDefaultDeny(f); r.Status != StatusUnknown {
		t.Fatalf("v6 unknown: %+v", r)
	}
	f.Firewall.DefaultInputV4 = "accept"
	if r := runFirewallDefaultDeny(f); r.Status != StatusFail {
		t.Fatalf("v4 accept with v6 unknown: %+v", r)
	}
}

func TestRunDockerFirewall(t *testing.T) {
	if r := runDockerFirewall(goodFacts()); r.Status != StatusNotApplicable {
		t.Fatalf("not present: %+v", r)
	}
	f := goodFacts()
	f.Docker = facts.DockerFacts{Present: true, Readable: false, PrivilegeDenied: true, Notes: []string{"no root"}}
	if r := runDockerFirewall(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("unreadable privilege: %+v", r)
	}
	f.Docker.PrivilegeDenied = false
	if r := runDockerFirewall(f); r.Status != StatusUnknown {
		t.Fatalf("unreadable unknown: %+v", r)
	}
	f = goodFacts()
	f.Docker = facts.DockerFacts{
		Present: true, Readable: true,
		Containers: []facts.DockerContainer{
			{Name: "web", Running: true, Ports: []facts.PublishedPort{{HostIP: "0.0.0.0", HostPort: 80, ContainerPort: 80, Proto: "tcp", Scope: "public"}}},
			{Name: "stopped", Running: false, Ports: []facts.PublishedPort{{HostIP: "0.0.0.0", HostPort: 81, ContainerPort: 81, Proto: "tcp", Scope: "public"}}},
		},
	}
	r := runDockerFirewall(f)
	if r.Status != StatusFail || !strings.Contains(r.Summary, "1 public port binding") {
		t.Fatalf("public binding: %+v", r)
	}
	f.Docker.Containers = []facts.DockerContainer{
		{Name: "db", Running: true, Ports: []facts.PublishedPort{{HostIP: "127.0.0.1", HostPort: 5432, ContainerPort: 5432, Proto: "tcp", Scope: "loopback"}}},
	}
	if r := runDockerFirewall(f); r.Status != StatusPass {
		t.Fatalf("loopback binding: %+v", r)
	}
	f.Docker.Containers = nil
	if r := runDockerFirewall(f); r.Status != StatusPass {
		t.Fatalf("no ports: %+v", r)
	}
}

func TestRunSensitiveServices(t *testing.T) {
	if r := runSensitiveServices(goodFacts()); r.Status != StatusPass {
		t.Fatalf("base pass: %+v", r)
	}

	f := goodFacts()
	addPublicListener(&f, 5432, "ipv4")
	if r := runSensitiveServices(f); r.Status != StatusPass {
		t.Fatalf("blocked by firewall should pass: %+v", r)
	}

	f.Firewall.Rules = append(f.Firewall.Rules, facts.FirewallRule{Action: "allow", Proto: "tcp", PortStart: 5432, PortEnd: 5432, Source: "any", Family: "ipv4"})
	r := runSensitiveServices(f)
	if r.Status != StatusFail || !r.Critical || !strings.Contains(r.Summary, "PostgreSQL") {
		t.Fatalf("exposed database: %+v", r)
	}

	f = goodFacts()
	f.Firewall.Status = facts.FirewallInactive
	addPublicListener(&f, 6379, "ipv4")
	if r := runSensitiveServices(f); r.Status != StatusFail || !r.Critical {
		t.Fatalf("inactive firewall with redis: %+v", r)
	}

	f = goodFacts()
	f.Firewall.Complete = false
	addPublicListener(&f, 5432, "ipv4")
	if r := runSensitiveServices(f); r.Status != StatusUnknown {
		t.Fatalf("incomplete firewall: %+v", r)
	}

	f = goodFacts()
	f.Firewall.Complete = false
	f.Firewall.PrivilegeLimited = true
	addPublicListener(&f, 5432, "ipv4")
	if r := runSensitiveServices(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("privilege limited firewall: %+v", r)
	}

	// Docker-published sensitive port bypasses host firewall even when the
	// host firewall denies the port.
	f = goodFacts()
	f.Docker = facts.DockerFacts{
		Present: true, Readable: true,
		Containers: []facts.DockerContainer{{
			Name: "pg", Image: "postgres:16", Running: true,
			Ports: []facts.PublishedPort{{HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Proto: "tcp", Scope: "public"}},
		}},
	}
	f.Listeners = []facts.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 5432, Family: "ipv4", Scope: "public", Process: "docker-proxy"}}
	r = runSensitiveServices(f)
	if r.Status != StatusFail || !r.Critical || !strings.Contains(r.Summary, "Docker") {
		t.Fatalf("docker public database: %+v", r)
	}
	if got := strings.Count(strings.Join(r.Evidence, "\n"), "PostgreSQL"); got != 1 {
		t.Fatalf("expected one exposure line, got %d: %+v", got, r.Evidence)
	}

	f.Docker.Containers[0].Ports[0].Scope = "loopback"
	f.Docker.Containers[0].Ports[0].HostIP = "127.0.0.1"
	f.Listeners = nil
	if r := runSensitiveServices(f); r.Status != StatusPass {
		t.Fatalf("docker loopback database: %+v", r)
	}

	f = goodFacts()
	f.Listeners = []facts.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 6379, Family: "ipv4", Scope: "public", Process: "docker-proxy"}}
	if r := runSensitiveServices(f); r.Status != StatusFail || !r.Critical {
		t.Fatalf("unmatched docker-proxy should be treated as bypass: %+v", r)
	}

	f = goodFacts()
	f.Docker = facts.DockerFacts{Present: true, Readable: false, PrivilegeDenied: true, Notes: []string{"no root"}}
	addPublicListener(&f, 5432, "ipv4")
	if r := runSensitiveServices(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("docker unreadable with hidden listener: %+v", r)
	}
	f.Listeners = nil
	if r := runSensitiveServices(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("docker unreadable no listeners: %+v", r)
	}
	f.Docker.PrivilegeDenied = false
	if r := runSensitiveServices(f); r.Status != StatusUnknown {
		t.Fatalf("docker unreadable non-privilege: %+v", r)
	}

	// Known process label on a non-standard port is detected.
	f = goodFacts()
	f.Listeners = []facts.Listener{{Proto: "tcp", Address: "0.0.0.0", Port: 9443, Family: "ipv4", Scope: "public", Process: "portainer"}}
	if r := runSensitiveServices(f); r.Status != StatusPass {
		t.Fatalf("firewalled admin panel: %+v", r)
	}
	f.Firewall.DefaultInputV4 = "accept"
	f.Firewall.Rules = nil
	r = runSensitiveServices(f)
	if r.Status != StatusFail || !strings.Contains(r.Summary, "Portainer") {
		t.Fatalf("exposed admin panel: %+v", r)
	}
}

func TestRunUpdates(t *testing.T) {
	if r := runUpdates(goodFacts()); r.Status != StatusPass {
		t.Fatalf("pass: %+v", r)
	}
	f := goodFacts()
	f.Updates.PeriodicUpgrade = false
	if r := runUpdates(f); r.Status != StatusFail {
		t.Fatalf("missing upgrade: %+v", r)
	}
	f = goodFacts()
	f.Updates.Timer = "disabled"
	if r := runUpdates(f); r.Status != StatusFail {
		t.Fatalf("disabled timer: %+v", r)
	}
	f.Updates.Timer = "masked"
	if r := runUpdates(f); r.Status != StatusFail {
		t.Fatalf("masked timer: %+v", r)
	}
	for _, timer := range []string{"unknown", "absent", "static"} {
		f = goodFacts()
		f.Updates.Timer = timer
		if r := runUpdates(f); r.Status != StatusWarn {
			t.Fatalf("timer %s: %+v", timer, r)
		}
	}
	f = goodFacts()
	f.Updates.ConfigReadable = false
	f.Updates.PrivilegeDenied = true
	if r := runUpdates(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("privilege denied: %+v", r)
	}
	f.Updates.PrivilegeDenied = false
	if r := runUpdates(f); r.Status != StatusUnknown {
		t.Fatalf("config unreadable: %+v", r)
	}
	f = goodFacts()
	f.Updates.Manager = ""
	if r := runUpdates(f); r.Status != StatusUnknown {
		t.Fatalf("unknown manager: %+v", r)
	}
	f.Updates.Manager = "apk"
	if r := runUpdates(f); r.Status != StatusUnknown {
		t.Fatalf("unsupported manager: %+v", r)
	}
	f = goodFacts()
	f.Updates.RebootRequired = true
	if r := runUpdates(f); r.Status != StatusPass || !strings.Contains(strings.Join(r.Evidence, "\n"), "reboot") {
		t.Fatalf("reboot note: %+v", r)
	}
}

func TestRunWebCloudflare(t *testing.T) {
	if r := runWebCloudflare(goodFacts()); r.Status != StatusNotApplicable {
		t.Fatalf("no listeners: %+v", r)
	}
	f := goodFacts()
	f.Web.CloudflaredRunning = true
	if r := runWebCloudflare(f); r.Status != StatusPass {
		t.Fatalf("cloudflared no listeners: %+v", r)
	}
	f = goodFacts()
	f.Web.CloudflaredInstalled = true
	if r := runWebCloudflare(f); r.Status != StatusNotApplicable || !strings.Contains(strings.Join(r.Evidence, "\n"), "installed") {
		t.Fatalf("installed but stopped: %+v", r)
	}

	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	if r := runWebCloudflare(f); r.Status != StatusPass {
		t.Fatalf("cloudflare-only firewall: %+v", r)
	}

	f = goodFacts()
	addPublicListener(&f, 80, "ipv4")
	addPublicListener(&f, 443, "ipv6")
	if r := runWebCloudflare(f); r.Status != StatusPass {
		t.Fatalf("dual-stack filtered: %+v", r)
	}

	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	f.Firewall.Rules = append(f.Firewall.Rules, facts.FirewallRule{Action: "allow", Proto: "tcp", PortStart: 443, PortEnd: 443, Source: "any", Family: "ipv4"})
	if r := runWebCloudflare(f); r.Status != StatusFail {
		t.Fatalf("public web reachable: %+v", r)
	}

	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	f.Firewall.Status = facts.FirewallInactive
	if r := runWebCloudflare(f); r.Status != StatusFail {
		t.Fatalf("inactive firewall: %+v", r)
	}

	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	f.Firewall.Status = facts.FirewallUnreadable
	f.Firewall.PrivilegeLimited = true
	f.Firewall.Complete = false
	if r := runWebCloudflare(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("unreadable firewall: %+v", r)
	}

	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	f.Firewall.Complete = false
	f.Firewall.PrivilegeLimited = true
	if r := runWebCloudflare(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("privilege limited firewall: %+v", r)
	}
	f.Firewall.PrivilegeLimited = false
	if r := runWebCloudflare(f); r.Status != StatusUnknown {
		t.Fatalf("incomplete firewall: %+v", r)
	}

	// Docker bypass and unreadable Docker metadata.
	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	f.Docker = facts.DockerFacts{
		Present: true, Readable: true,
		Containers: []facts.DockerContainer{{
			Name: "traefik", Running: true,
			Ports: []facts.PublishedPort{{HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443, Proto: "tcp", Scope: "public"}},
		}},
	}
	if r := runWebCloudflare(f); r.Status != StatusFail || !strings.Contains(strings.Join(r.Evidence, "\n"), "Docker") {
		t.Fatalf("docker web bypass: %+v", r)
	}

	f.Docker.Containers[0].Ports[0].Scope = "loopback"
	f.Docker.Containers[0].Ports[0].HostIP = "127.0.0.1"
	if r := runWebCloudflare(f); r.Status != StatusPass {
		t.Fatalf("loopback docker publish should not bypass: %+v", r)
	}

	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	f.Docker = facts.DockerFacts{Present: true, Readable: false, PrivilegeDenied: true, Notes: []string{"no root"}}
	if r := runWebCloudflare(f); r.Status != StatusSkippedPrivilege {
		t.Fatalf("docker unreadable privilege: %+v", r)
	}
	f.Docker.PrivilegeDenied = false
	if r := runWebCloudflare(f); r.Status != StatusUnknown {
		t.Fatalf("docker unreadable unknown: %+v", r)
	}

	// If the host firewall explicitly allows arbitrary sources, the check
	// fails even when Docker metadata is unreadable.
	f = goodFacts()
	addPublicListener(&f, 443, "ipv4")
	f.Docker = facts.DockerFacts{Present: true, Readable: false, PrivilegeDenied: true}
	f.Firewall.Rules = append(f.Firewall.Rules, facts.FirewallRule{Action: "allow", Proto: "tcp", PortStart: 443, PortEnd: 443, Source: "any", Family: "ipv4"})
	if r := runWebCloudflare(f); r.Status != StatusFail {
		t.Fatalf("explicit allow beats docker uncertainty: %+v", r)
	}
}

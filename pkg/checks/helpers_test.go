package checks

import (
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func goodFacts() facts.Facts {
	return facts.Facts{
		OS:   facts.OSInfo{ID: "ubuntu", PrettyName: "Ubuntu 24.04 LTS"},
		Host: facts.HostInfo{EffectiveUID: 0, Root: true},
		SSH: facts.SSHFacts{
			Source:         "sshd -T",
			Available:      true,
			ConfigReadable: true,
			Settings: map[string]string{
				"passwordauthentication":       "no",
				"kbdinteractiveauthentication": "no",
				"permitrootlogin":              "no",
				"permitemptypasswords":         "no",
				"pubkeyauthentication":         "yes",
				"authorizedkeysfile":           ".ssh/authorized_keys .ssh/authorized_keys2",
				"authenticationmethods":        "any",
			},
			AuthorizedKeys: []facts.UserKeys{
				{User: "alice", Admin: true, Login: true, Keys: 1, Files: 1},
			},
		},
		Firewall: facts.FirewallFacts{
			Status:         facts.FirewallActive,
			Backend:        "ufw",
			DefaultInputV4: "drop",
			DefaultInputV6: "drop",
			Complete:       true,
			Rules: []facts.FirewallRule{
				{Action: "allow", Proto: "tcp", PortStart: 443, PortEnd: 443, Source: "104.16.0.0/13", Family: "ipv4"},
				{Action: "allow", Proto: "tcp", PortStart: 443, PortEnd: 443, Source: "2606:4700::/32", Family: "ipv6"},
			},
		},
		Listeners: []facts.Listener{},
		Users:     facts.UsersFacts{Readable: true, SudoUsers: []string{"alice"}},
		Docker:    facts.DockerFacts{Present: false, Readable: true},
		Web:       facts.WebFacts{},
		Updates: facts.UpdatesFacts{
			Manager:         "apt",
			ConfigReadable:  true,
			PeriodicUpdate:  true,
			PeriodicUpgrade: true,
			SecurityUpdates: true,
			Timer:           "enabled",
		},
		Bruteforce: facts.BruteforceFacts{
			Fail2banInstalled: true,
			Fail2banActive:    true,
			SSHDJailEnabled:   true,
		},
		DockerGuard: facts.DockerGuardFacts{ManifestReadable: true},
	}
}

func addPublicListener(f *facts.Facts, port int, family string) {
	addr := "0.0.0.0"
	if family == "ipv6" {
		addr = "::"
	}
	f.Listeners = append(f.Listeners, facts.Listener{
		Proto: "tcp", Address: addr, Port: port, Family: family, Scope: "public",
	})
}

func setSSH(f *facts.Facts, key, value string) {
	if f.SSH.Settings == nil {
		f.SSH.Settings = map[string]string{}
	}
	if value == "" {
		delete(f.SSH.Settings, key)
		return
	}
	f.SSH.Settings[key] = value
}

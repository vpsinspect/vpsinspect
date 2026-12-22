package facts

import (
	"fmt"
	"os"
)

// HostInfo is basic identity of the machine being inspected.
type HostInfo struct {
	Hostname     string `json:"hostname,omitempty"`
	EffectiveUID int    `json:"effective_uid"`
	Root         bool   `json:"root"`
}

// Facts is a point-in-time read-only snapshot shared by all checks.
type Facts struct {
	OS        OSInfo        `json:"os"`
	Host      HostInfo      `json:"host"`
	SSH       SSHFacts      `json:"ssh"`
	Firewall  FirewallFacts `json:"firewall"`
	Listeners []Listener    `json:"listeners"`
	Users     UsersFacts    `json:"users"`
	Docker    DockerFacts   `json:"docker"`
	Web          WebFacts          `json:"web"`
	Updates      UpdatesFacts      `json:"updates"`
	Bruteforce   BruteforceFacts   `json:"bruteforce"`
	DockerGuard  DockerGuardFacts  `json:"docker_guard"`
}

// Collect reads local system facts without network access or writes.
func Collect() (Facts, error) {
	return collectFromRoot("/")
}

func collectFromRoot(root string) (Facts, error) {
	osInfo, err := loadOSReleaseFromRoot(root)
	if err != nil {
		return Facts{}, err
	}
	hostname, _ := os.Hostname()
	euid := os.Geteuid()
	users, accounts := collectUsers(root)
	listeners := collectListeners(root)
	return Facts{
		OS: osInfo,
		Host: HostInfo{
			Hostname:     hostname,
			EffectiveUID: euid,
			Root:         euid == 0,
		},
		SSH:       collectSSH(root, accounts),
		Firewall:  collectFirewall(root),
		Listeners: listeners,
		Users:     users,
		Docker:    collectDocker(root),
		Web:         detectCloudflared(root),
		Updates:     collectUpdates(root, osInfo),
		Bruteforce:  collectBruteforce(root),
		DockerGuard: collectDockerGuard(root),
	}, nil
}

func loadOSReleaseFromRoot(root string) (OSInfo, error) {
	osInfo, err := loadOSReleaseAt(root, "/etc/os-release")
	if err != nil {
		osInfo, err = loadOSReleaseAt(root, "/usr/lib/os-release")
		if err != nil {
			return OSInfo{}, err
		}
	}
	return osInfo, nil
}

func loadOSReleaseAt(root, abs string) (OSInfo, error) {
	switch abs {
	case "/etc/os-release", "/usr/lib/os-release":
	default:
		return OSInfo{}, fmt.Errorf("unsupported os-release path %q", abs)
	}
	path := rootJoin(root, abs)
	f, err := os.Open(path) //nolint:gosec // fixed system path under the inspected root
	if err != nil {
		return OSInfo{}, fmt.Errorf("open %s: %w", abs, err)
	}
	defer func() { _ = f.Close() }()
	return parseOSRelease(f)
}

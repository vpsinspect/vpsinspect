package facts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
)

// DockerGuardPath is the manifest securemyvps writes when DOCKER-USER rules are applied.
const DockerGuardPath = "/var/lib/securemyvps/docker-user-guard.json"

// DockerGuardFacts describes ingress filtering applied ahead of Docker publishes.
type DockerGuardFacts struct {
	Applied            bool  `json:"applied"`
	WebCloudflareOnly  bool  `json:"web_cloudflare_only,omitempty"`
	DropPorts          []int `json:"drop_ports,omitempty"`
	ManifestReadable   bool  `json:"manifest_readable"`
	Notes              []string `json:"notes,omitempty"`
}

type dockerGuardManifest struct {
	Version           int    `json:"version"`
	WebCloudflareOnly bool   `json:"web_cloudflare_only"`
	DropPorts         []int  `json:"drop_ports"`
}

func collectDockerGuard(root string) DockerGuardFacts {
	path := rootJoin(root, DockerGuardPath)
	data, err := os.ReadFile(path) //nolint:gosec // fixed system path
	if err != nil {
		if os.IsNotExist(err) {
			return DockerGuardFacts{ManifestReadable: true}
		}
		return DockerGuardFacts{
			ManifestReadable: false,
			Notes:            []string{"cannot read docker-user guard manifest: " + filepath.Base(path)},
		}
	}
	var m dockerGuardManifest
	if json.Unmarshal(data, &m) != nil || m.Version < 1 {
		return DockerGuardFacts{
			ManifestReadable: false,
			Notes:            []string{"docker-user guard manifest is missing or invalid"},
		}
	}
	ports := append([]int(nil), m.DropPorts...)
	sort.Ints(ports)
	return DockerGuardFacts{
		Applied:           true,
		WebCloudflareOnly: m.WebCloudflareOnly,
		DropPorts:         ports,
		ManifestReadable:  true,
	}
}

// CoversPublicPublish reports whether the guard manifest claims ingress is filtered for p.
func (g DockerGuardFacts) CoversPublicPublish(p PublishedPort) bool {
	if !g.Applied {
		return false
	}
	if p.Scope != "public" {
		return true
	}
	if p.HostPort == 80 || p.HostPort == 443 {
		return g.WebCloudflareOnly
	}
	for _, port := range g.DropPorts {
		if port == p.HostPort {
			return true
		}
	}
	return false
}

// CoversAllPublicPublishes reports whether every running public Docker binding is claimed covered.
func (g DockerGuardFacts) CoversAllPublicPublishes(containers []DockerContainer) bool {
	if !g.Applied {
		return false
	}
	for _, c := range containers {
		if !c.Running {
			continue
		}
		for _, p := range c.Ports {
			if p.Scope != "public" {
				continue
			}
			if !g.CoversPublicPublish(p) {
				return false
			}
		}
	}
	return true
}
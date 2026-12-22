package facts

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// PublishedPort is a Docker host port binding.
type PublishedPort struct {
	ContainerPort int    `json:"container_port"`
	Proto         string `json:"proto"`
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	Scope         string `json:"scope"`
}

// DockerContainer is a read-only summary of a Docker container.
type DockerContainer struct {
	Name        string          `json:"name"`
	Image       string          `json:"image,omitempty"`
	Running     bool            `json:"running"`
	NetworkMode string          `json:"network_mode,omitempty"`
	Privileged  bool            `json:"privileged,omitempty"`
	MountDocker bool            `json:"mount_docker_sock,omitempty"`
	Ports       []PublishedPort `json:"ports,omitempty"`
}

// DockerFacts captures Docker presence and published port bindings. Rootless
// Docker, Podman, and containerd-only hosts are not inspected.
type DockerFacts struct {
	Present         bool              `json:"present"`
	Readable        bool              `json:"readable"`
	PrivilegeDenied bool              `json:"privilege_denied,omitempty"`
	Containers      []DockerContainer `json:"containers,omitempty"`
	Notes           []string          `json:"notes,omitempty"`
}

type dockerPortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

type dockerHostConfig struct {
	PortBindings map[string][]dockerPortBinding `json:"PortBindings"`
	NetworkMode  string                         `json:"NetworkMode"`
	Privileged   bool                           `json:"Privileged"`
	Binds        []string                       `json:"Binds"`
}

type dockerConfigV2 struct {
	Name  string `json:"Name"`
	State struct {
		Running bool `json:"Running"`
	} `json:"State"`
	Config struct {
		Image string `json:"Image"`
	} `json:"Config"`
	NetworkSettings struct {
		Ports map[string][]dockerPortBinding `json:"Ports"`
	} `json:"NetworkSettings"`
}

func dockerDataRoot(root string) string {
	// Respect a configured data-root when daemon.json is readable.
	if data, err := readSystemFile(root, "/etc/docker/daemon.json"); err == nil {
		var cfg struct {
			DataRoot string `json:"data-root"`
		}
		if json.Unmarshal(data, &cfg) == nil && strings.HasPrefix(cfg.DataRoot, "/") {
			return filepath.Clean(cfg.DataRoot)
		}
	}
	return "/var/lib/docker"
}

func collectDocker(root string) DockerFacts {
	out := DockerFacts{Readable: true}
	dataRoot := dockerDataRoot(root)
	containersDir := rootJoin(root, filepath.Join(dataRoot, "containers"))
	socketPath := rootJoin(root, "/var/run/docker.sock")
	dirInfo, dirErr := os.Stat(containersDir)
	socketInfo, sockErr := os.Stat(socketPath)
	dirExists := dirErr == nil && dirInfo.IsDir()
	socketExists := sockErr == nil && socketInfo.Mode()&os.ModeSocket != 0
	if !dirExists && !socketExists {
		return out
	}
	out.Present = true
	if !dirExists {
		out.Readable = false
		if isPermission(dirErr) {
			out.PrivilegeDenied = true
			out.Notes = append(out.Notes, "Docker container state is not readable without root")
		} else {
			out.Notes = append(out.Notes, "Docker socket found but container directory is missing at "+dataRoot)
		}
		return out
	}
	entries, err := os.ReadDir(containersDir)
	if err != nil {
		out.Readable = false
		if isPermission(err) {
			out.PrivilegeDenied = true
			out.Notes = append(out.Notes, "Docker container state is not readable without root")
		} else {
			out.Notes = append(out.Notes, "cannot read Docker container directory")
		}
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(containersDir, e.Name())
		shortID := e.Name()
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}

		var hc dockerHostConfig
		hcOK := false
		hcData, hcErr := os.ReadFile(filepath.Join(dir, "hostconfig.json")) //nolint:gosec // enumerated Docker container directory
		if hcErr != nil {
			if isPermission(hcErr) {
				out.Readable = false
				out.PrivilegeDenied = true
			}
		} else if json.Unmarshal(hcData, &hc) == nil {
			hcOK = true
		}

		var cfg dockerConfigV2
		cfgOK := false
		cfgData, cfgErr := os.ReadFile(filepath.Join(dir, "config.v2.json")) //nolint:gosec // enumerated Docker container directory
		if cfgErr != nil {
			if isPermission(cfgErr) {
				out.Readable = false
				out.PrivilegeDenied = true
			}
		} else if json.Unmarshal(cfgData, &cfg) == nil {
			cfgOK = true
		}

		// config.v2.json carries the running state for running containers.
		// Without it we cannot safely tell which published ports are active.
		if !cfgOK {
			out.Readable = false
			if hcErr == nil || cfgErr == nil {
				out.Notes = append(out.Notes, fmt.Sprintf("Docker container %s metadata is missing or malformed", shortID))
			}
			continue
		}
		if !hcOK {
			out.Notes = append(out.Notes, fmt.Sprintf("Docker container %s has no readable hostconfig.json; using resolved ports from config.v2.json", containerName(cfg, shortID)))
		}

		ctr := DockerContainer{
			Name:        containerName(cfg, shortID),
			Image:       cfg.Config.Image,
			Running:     cfg.State.Running,
			NetworkMode: hc.NetworkMode,
			Privileged:  hc.Privileged,
			MountDocker: hcOK && bindsDockerSocket(hc.Binds),
		}
		ports, unresolved := resolveDockerPorts(hc, hcOK, cfg)
		if unresolved {
			out.Readable = false
			out.Notes = append(out.Notes, fmt.Sprintf("Docker container %s has a published port binding with an unresolved host port", ctr.Name))
		}
		ctr.Ports = ports
		out.Containers = append(out.Containers, ctr)
	}
	sort.Slice(out.Containers, func(i, j int) bool {
		return out.Containers[i].Name < out.Containers[j].Name
	})
	out.Notes = dedupeStrings(out.Notes)
	return out
}

func bindsDockerSocket(binds []string) bool {
	for _, b := range binds {
		parts := strings.SplitN(b, ":", 2)
		if len(parts) == 0 {
			continue
		}
		src := parts[0]
		if strings.Contains(src, "docker.sock") {
			return true
		}
	}
	return false
}

func containerName(cfg dockerConfigV2, fallback string) string {
	name := strings.TrimPrefix(cfg.Name, "/")
	if name != "" {
		return name
	}
	return fallback
}

// resolveDockerPorts combines configured bindings from hostconfig.json with
// the resolved runtime bindings Docker records in config.v2.json. It reports
// unresolved when a declared binding has neither a valid configured host port
// nor a resolved runtime host port.
func resolveDockerPorts(hc dockerHostConfig, hcOK bool, cfg dockerConfigV2) ([]PublishedPort, bool) {
	configured := map[string][]dockerPortBinding{}
	if hcOK {
		configured = hc.PortBindings
	}
	resolved := cfg.NetworkSettings.Ports

	specs := map[string]bool{}
	for spec := range configured {
		specs[spec] = true
	}
	for spec, binds := range resolved {
		if len(binds) > 0 {
			specs[spec] = true
		}
	}
	specList := make([]string, 0, len(specs))
	for spec := range specs {
		specList = append(specList, spec)
	}
	sort.Strings(specList)

	seen := map[string]bool{}
	var out []PublishedPort
	unresolved := false
	for _, spec := range specList {
		cPort, proto := parseContainerPortSpec(spec)
		if cPort == 0 {
			unresolved = true
			continue
		}
		confBinds := configured[spec]
		resBinds := resolved[spec]
		declared := len(confBinds) > 0 || len(resBinds) > 0
		added := 0
		for _, b := range append(append([]dockerPortBinding{}, confBinds...), resBinds...) {
			hPort, err := strconv.Atoi(strings.TrimSpace(b.HostPort))
			if err != nil || hPort <= 0 || hPort > 65535 {
				continue
			}
			hostIP := strings.TrimSpace(b.HostIP)
			if hostIP == "" {
				hostIP = "0.0.0.0"
			}
			key := fmt.Sprintf("%s|%d|%d|%s", hostIP, hPort, cPort, proto)
			if seen[key] {
				added++ // resolved binding matches a configured binding
				continue
			}
			seen[key] = true
			added++
			scope := "public"
			if addr, parseErr := netip.ParseAddr(hostIP); parseErr == nil {
				scope = classifyScope(addr.Unmap())
			}
			out = append(out, PublishedPort{
				ContainerPort: cPort,
				Proto:         proto,
				HostIP:        hostIP,
				HostPort:      hPort,
				Scope:         scope,
			})
		}
		if declared && added == 0 {
			unresolved = true
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostPort != out[j].HostPort {
			return out[i].HostPort < out[j].HostPort
		}
		if out[i].ContainerPort != out[j].ContainerPort {
			return out[i].ContainerPort < out[j].ContainerPort
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].HostIP < out[j].HostIP
	})
	return out, unresolved
}

func parseContainerPortSpec(spec string) (int, string) {
	portPart, proto, ok := strings.Cut(spec, "/")
	if !ok {
		proto = "tcp"
	}
	proto = strings.ToLower(proto)
	if proto != "tcp" && proto != "udp" {
		return 0, ""
	}
	p, err := strconv.Atoi(portPart)
	if err != nil || p <= 0 || p > 65535 {
		return 0, ""
	}
	return p, proto
}

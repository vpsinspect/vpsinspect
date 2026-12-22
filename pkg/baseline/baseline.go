package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

// DefaultPath is the on-disk drift baseline location.
const DefaultPath = "/var/lib/vpsinspect/baseline.json"

// Snapshot is a stable fingerprint for drift detection.
type Snapshot struct {
	Version   int       `json:"version"`
	SavedAt   time.Time `json:"saved_at"`
	Hostname  string    `json:"hostname,omitempty"`
	Listeners []string  `json:"listeners"`
	DockerPub []string  `json:"docker_public"`
}

// FromFacts builds a snapshot from collected facts.
func FromFacts(f facts.Facts) Snapshot {
	var listeners []string
	for _, l := range f.Listeners {
		if !l.IsPublic() {
			continue
		}
		listeners = append(listeners, fmt.Sprintf("%s:%d/%s:%s", l.Family, l.Port, l.Proto, strings.TrimSpace(l.Address)))
	}
	sort.Strings(listeners)

	var dockerPub []string
	for _, c := range f.Docker.Containers {
		if !c.Running {
			continue
		}
		for _, p := range c.Ports {
			if p.Scope != "public" {
				continue
			}
			dockerPub = append(dockerPub, fmt.Sprintf("%s:%s:%d->%d/%s",
				c.Name, strings.TrimSpace(p.HostIP), p.HostPort, p.ContainerPort, p.Proto))
		}
	}
	sort.Strings(dockerPub)

	return Snapshot{
		Version:   1,
		SavedAt:   time.Now().UTC(),
		Hostname:  f.Host.Hostname,
		Listeners: listeners,
		DockerPub: dockerPub,
	}
}

// Save writes the snapshot to path (creates parent dir).
func Save(path string, snap Snapshot) error {
	if path == "" {
		path = DefaultPath
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644) //nolint:gosec // world-readable drift snapshot
}

// Load reads a snapshot from path.
func Load(path string) (Snapshot, error) {
	if path == "" {
		path = DefaultPath
	}
	data, err := os.ReadFile(path) //nolint:gosec // operator-controlled path
	if err != nil {
		return Snapshot{}, err
	}
	var snap Snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

// Diff returns human-readable changes (empty if none).
func Diff(before, after Snapshot) []string {
	var changes []string
	addSetDiff := func(label string, a, b []string) {
		am := map[string]bool{}
		for _, s := range a {
			am[s] = true
		}
		bm := map[string]bool{}
		for _, s := range b {
			bm[s] = true
		}
		for _, s := range b {
			if !am[s] {
				changes = append(changes, fmt.Sprintf("+ %s: %s", label, s))
			}
		}
		for _, s := range a {
			if !bm[s] {
				changes = append(changes, fmt.Sprintf("- %s: %s", label, s))
			}
		}
	}
	addSetDiff("public listener", before.Listeners, after.Listeners)
	addSetDiff("docker publish", before.DockerPub, after.DockerPub)
	return changes
}
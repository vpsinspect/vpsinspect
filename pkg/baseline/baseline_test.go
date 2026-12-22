package baseline

import (
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func TestDiffDetectsNewListener(t *testing.T) {
	before := Snapshot{Listeners: []string{"ipv4:22/tcp:0.0.0.0"}}
	after := Snapshot{Listeners: []string{"ipv4:22/tcp:0.0.0.0", "ipv4:443/tcp:0.0.0.0"}}
	changes := Diff(before, after)
	if len(changes) != 1 {
		t.Fatalf("changes: %v", changes)
	}
}

func TestFromFactsDockerPublish(t *testing.T) {
	f := facts.Facts{
		Docker: facts.DockerFacts{
			Containers: []facts.DockerContainer{{
				Name: "db", Running: true,
				Ports: []facts.PublishedPort{{
					HostIP: "0.0.0.0", HostPort: 5432, ContainerPort: 5432, Proto: "tcp", Scope: "public",
				}},
			}},
		},
	}
	s := FromFacts(f)
	if len(s.DockerPub) != 1 {
		t.Fatalf("docker pub: %v", s.DockerPub)
	}
}
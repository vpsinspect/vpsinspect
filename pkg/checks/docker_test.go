package checks

import (
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func TestDockerEscapePass(t *testing.T) {
	f := facts.Facts{
		Docker: facts.DockerFacts{
			Present:  true,
			Readable: true,
			Containers: []facts.DockerContainer{
				{Name: "app", Running: true, NetworkMode: "bridge"},
			},
		},
	}
	r := runDockerEscapeRisks(f)
	if r.Status != StatusPass {
		t.Fatalf("status %s: %+v", r.Status, r)
	}
}

func TestDockerEscapeFailPrivileged(t *testing.T) {
	f := facts.Facts{
		Docker: facts.DockerFacts{
			Present:  true,
			Readable: true,
			Containers: []facts.DockerContainer{
				{Name: "bad", Running: true, Privileged: true},
			},
		},
	}
	r := runDockerEscapeRisks(f)
	if r.Status != StatusFail {
		t.Fatalf("status %s", r.Status)
	}
}

func TestDockerEscapeCriticalSock(t *testing.T) {
	f := facts.Facts{
		Docker: facts.DockerFacts{
			Present:  true,
			Readable: true,
			Containers: []facts.DockerContainer{
				{Name: "portainer", Running: true, MountDocker: true},
			},
		},
	}
	r := runDockerEscapeRisks(f)
	if r.Status != StatusFail || !r.Critical {
		t.Fatalf("want critical fail, got %+v", r)
	}
}
package checks

import (
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func TestDockerFirewallPassWithGuard(t *testing.T) {
	f := facts.Facts{
		Docker: facts.DockerFacts{
			Present:  true,
			Readable: true,
			Containers: []facts.DockerContainer{{
				Name: "traefik", Running: true,
				Ports: []facts.PublishedPort{{
					HostIP: "0.0.0.0", HostPort: 443, ContainerPort: 443, Proto: "tcp", Scope: "public",
				}},
			}},
		},
		DockerGuard: facts.DockerGuardFacts{
			Applied:           true,
			WebCloudflareOnly: true,
		},
	}
	r := runDockerFirewall(f)
	if r.Status != StatusPass {
		t.Fatalf("expected pass with guard, got %s: %s", r.Status, r.Summary)
	}
}
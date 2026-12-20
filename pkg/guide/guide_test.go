package guide

import (
	"strings"
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func TestBuild_ordersSSHBeforeFirewall(t *testing.T) {
	results := []checks.Result{
		{ID: "VPS-FW-001", Status: checks.StatusFail, Summary: "no firewall"},
		{ID: "VPS-SSH-002", Status: checks.StatusFail, Summary: "passwords on"},
	}
	summary := checks.Summary{Score: 40, Grade: "F"}
	rep := Build(facts.Facts{}, results, summary)
	if len(rep.NeedsAction) < 2 {
		t.Fatalf("expected at least 2 steps, got %d", len(rep.NeedsAction))
	}
	if rep.NeedsAction[0].RuleIDs[0] != "VPS-SSH-002" {
		t.Fatalf("expected SSH step first, got %v", rep.NeedsAction[0].RuleIDs)
	}
	text := FormatText(rep)
	if !strings.Contains(text, "Tailscale") {
		t.Fatal("expected baseline Tailscale guidance")
	}
}
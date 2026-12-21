package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func TestRenderRichContainsEmojiAndScore(t *testing.T) {
	f := facts.Facts{
		OS:   facts.OSInfo{ID: "ubuntu", PrettyName: "Ubuntu 22.04 LTS"},
		Host: facts.HostInfo{Hostname: "demo", EffectiveUID: 0, Root: true},
	}
	results := checks.Evaluate(f)
	summary := checks.Summarize(results)

	var buf bytes.Buffer
	Render(&buf, f, results, summary, Options{Plain: false, Color: false, Animate: false})
	out := buf.String()
	for _, want := range []string{"📖", "✅", "Chapter by chapter", "Copy block for an AI assistant", "Start here if you want 100/100", "Read-only audit"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in rich output:\n%s", want, out)
		}
	}
}

func TestRenderPlainLegacy(t *testing.T) {
	f := facts.Facts{
		OS:   facts.OSInfo{ID: "ubuntu", PrettyName: "Ubuntu 24.04 LTS"},
		Host: facts.HostInfo{Hostname: "test-host", EffectiveUID: 1000, Root: false},
	}
	results := checks.Evaluate(f)
	summary := checks.Summarize(results)

	var buf bytes.Buffer
	Render(&buf, f, results, summary, Options{Plain: true})
	out := buf.String()
	if !strings.Contains(out, "PASS") || strings.Contains(out, "📖") {
		t.Fatalf("expected plain PASS layout without emoji, got:\n%s", out)
	}
}
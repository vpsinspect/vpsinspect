// Package report renders human-readable audit output.
package report

import (
	"io"
	"os"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/version"
)

// Mode selects product-specific framing in the rich report.
type Mode string

const (
	// ModeAudit is the default vpsinspect read-only report.
	ModeAudit Mode = "audit"
	// ModePlan is securemyvps plan: same audit cards plus an automation section.
	ModePlan Mode = "plan"
)

// PlanAction is one securemyvps remediation listed after the audit.
type PlanAction struct {
	RuleID     string
	Risk       string
	Title      string
	Automated  bool
	SkipReason string
}

// Options controls terminal rendering.
type Options struct {
	// Plain uses the legacy column layout (no emoji, no ANSI). Use for pipes and scripts.
	Plain bool
	// Color enables ANSI styling in rich mode.
	Color bool
	// Animate adds short pauses between sections (TTY interactive runs only).
	Animate bool
	// Mode changes titles and footers (securemyvps plan).
	Mode Mode
	// ToolLabel overrides the default vpsinspect version line (e.g. securemyvps + vpsinspect).
	ToolLabel string
	// PlanActions lists automations when ModePlan is set.
	PlanActions []PlanAction
}

// IsTerminal reports whether w is a character device (interactive terminal).
func IsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// DefaultOptions picks rich output on a terminal, plain when piped.
func DefaultOptions(w io.Writer, noColor, noAnimate bool) Options {
	term := IsTerminal(w)
	plain := !term
	return Options{
		Plain:   plain,
		Color:   term && !noColor,
		Animate: term && !noAnimate && os.Getenv("CI") == "",
	}
}

// Render writes the human-readable audit report.
func Render(w io.Writer, f facts.Facts, results []checks.Result, s checks.Summary, opts Options) {
	if opts.Plain {
		renderPlain(w, f, results, s)
		return
	}
	renderRich(w, f, results, s, opts)
}

func hostLine(f facts.Facts) string {
	line := f.OS.Summary()
	if f.Host.Hostname != "" {
		line = f.Host.Hostname + " (" + line + ")"
	}
	return line
}

func toolHeader() string {
	return version.Name + " " + version.Version
}
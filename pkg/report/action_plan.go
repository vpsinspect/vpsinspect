package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/guide"
)

func showActionPlan(summary checks.Summary, results []checks.Result) bool {
	if summary.Score < 100 || summary.Failed > 0 || summary.Warnings > 0 ||
		summary.Skipped > 0 || summary.Unknown > 0 {
		return true
	}
	for _, r := range results {
		if r.Status == checks.StatusFail || r.Status == checks.StatusWarn {
			return true
		}
	}
	return false
}

func writeActionPlan(w io.Writer, f facts.Facts, results []checks.Result, summary checks.Summary, st style) {
	if !showActionPlan(summary, results) {
		fmt.Fprintln(w)
		fmt.Fprintf(w, "  %s %s\n", st.green("🌟"), st.bold("You cleared every scored check — nice work."))
		fmt.Fprintf(w, "  %s\n", st.dim("Optional: run with --guide for Tailscale/crypto baselines, or securemyvps plan for automation."))
		writeLLMBlock(w, f, results, summary, st, true)
		return
	}

	rep := guide.Build(f, results, summary)

	fmt.Fprintln(w)
	fmt.Fprintln(w, st.bold("  🎯  What to do next (priority order)"))
	fmt.Fprintln(w, st.dim("  Fix higher items first; keep a second SSH session open for disruptive steps."))
	fmt.Fprintln(w)

	if len(rep.NeedsAction) == 0 {
		fmt.Fprintf(w, "  %s\n", st.dim("  Re-run as root if checks were skipped — then address any new failures above."))
	} else {
		for i, s := range rep.NeedsAction {
			riskIcon := riskEmoji(s.Risk)
			fmt.Fprintf(w, "  %s  %s\n", st.bold(fmt.Sprintf("%d.", i+1)), st.bold(s.Title))
			fmt.Fprintf(w, "     %s %s  %s\n", riskIcon, st.dim(string(s.Risk)), st.dim(strings.Join(s.RuleIDs, ", ")))
			if s.Why != "" {
				for _, line := range wrapWords(s.Why, 62, "     ") {
					fmt.Fprintln(w, line)
				}
			}
			for _, line := range s.Do {
				fmt.Fprintf(w, "     → %s\n", line)
			}
			if s.Automate != "" {
				fmt.Fprintf(w, "     %s securemyvps: apply --dry-run --only %s\n", st.cyan("⚙"), strings.Join(s.RuleIDs, ","))
			}
			fmt.Fprintln(w)
		}
	}

	fmt.Fprintf(w, "  %s %s\n", st.cyan("📋"), st.bold("Copy block for an AI assistant (paste into ChatGPT, Claude, etc.)"))
	fmt.Fprintln(w, st.dim("  ─── begin copy ───"))
	writeLLMBlock(w, f, results, summary, st, false)
	fmt.Fprintln(w, st.dim("  ─── end copy ───"))
	fmt.Fprintln(w)
}

func riskEmoji(r guide.Risk) string {
	switch r {
	case guide.RiskSafe:
		return "🟢"
	case guide.RiskModerate:
		return "🟡"
	case guide.RiskDisruptive:
		return "🔴"
	default:
		return "•"
	}
}

func writeLLMBlock(w io.Writer, f facts.Facts, results []checks.Result, summary checks.Summary, st style, perfect bool) {
	rep := guide.Build(f, results, summary)
	var b strings.Builder

	b.WriteString("Help me harden this Linux VPS toward a vpsinspect score of 100/100.\n")
	b.WriteString("Be conservative: never lock me out of SSH; explain risks before disruptive steps.\n\n")
	fmt.Fprintf(&b, "Host: %s\n", hostLine(f))
	fmt.Fprintf(&b, "Audit tool: %s\n", toolHeader())
	fmt.Fprintf(&b, "Current score: %d/100 (grade %s)\n\n", summary.Score, summary.Grade)

	b.WriteString("## Failed or incomplete checks\n")
	hasIssues := false
	for _, r := range results {
		if r.Status == checks.StatusPass || r.Status == checks.StatusNotApplicable {
			continue
		}
		hasIssues = true
		fmt.Fprintf(&b, "- %s [%s] %s\n  Summary: %s\n", r.ID, r.Status, r.Title, r.Summary)
		if r.Recommendation != "" {
			fmt.Fprintf(&b, "  Recommended fix: %s\n", r.Recommendation)
		}
	}
	if !hasIssues {
		b.WriteString("- None (all scored checks passed).\n")
	}

	b.WriteString("\n## Priority tasks (do in this order)\n")
	if len(rep.NeedsAction) == 0 {
		b.WriteString("1. Re-run `sudo vpsinspect` if any checks were skipped without root.\n")
	} else {
		for i, s := range rep.NeedsAction {
			fmt.Fprintf(&b, "%d. [%s] %s (rules: %s)\n", i+1, s.Risk, s.Title, strings.Join(s.RuleIDs, ", "))
			for _, line := range s.Do {
				fmt.Fprintf(&b, "   - %s\n", line)
			}
			if len(s.Verify) > 0 {
				fmt.Fprintf(&b, "   Verify: %s\n", strings.Join(s.Verify, "; "))
			}
		}
	}

	b.WriteString("\n## After changes\n")
	b.WriteString("- Re-run: curl -fsSL https://github.com/vpsinspect/vpsinspect/releases/latest/download/audit.sh | sudo bash\n")
	b.WriteString("- Optional automation: curl -fsSL https://github.com/securemyvps/securemyvps/releases/latest/download/harden.sh | sudo bash -s -- plan\n")

	if perfect {
		b.WriteString("\n## Optional baseline (not required for score)\n")
		for _, s := range rep.Baseline {
			fmt.Fprintf(&b, "- [%s] %s\n", s.Risk, s.Title)
		}
	}

	b.WriteString("\nAsk me for my stack (Docker, panel, Cloudflare, provider) before changing firewall or published ports.\n")

	// LLM block: no ANSI, indented for terminal
	for _, line := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		fmt.Fprintf(w, "  %s\n", line)
	}
}

func writeActionPlanPlain(w io.Writer, f facts.Facts, results []checks.Result, summary checks.Summary) {
	st := style{on: false}
	writeActionPlan(w, f, results, summary, st)
}
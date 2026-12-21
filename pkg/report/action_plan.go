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
	rep := guide.Build(f, results, summary)

	if !showActionPlan(summary, results) {
		outPrintln(w)
		outPrintf(w, "  %s %s\n", st.green("🌟"), st.bold("You cleared every scored check — nice work."))
		outPrintf(w, "  %s\n", st.dim("Optional: run with --guide for Tailscale/crypto baselines, or securemyvps plan for automation."))
		writeLLMBlock(w, f, results, summary, st, true)
		writeStartHereSummary(w, f, rep, summary, st)
		return
	}

	outPrintln(w)
	outPrintln(w, st.bold("  🎯  What to do next (priority order)"))
	outPrintln(w, st.dim("  Start at #1 and work down. Fix 🔴 Disruptive items only with a backup SSH session open."))
	outPrintln(w)

	if len(rep.NeedsAction) == 0 {
		outPrintf(w, "  %s\n", st.dim("  Re-run as root if checks were skipped — then address any new failures above."))
	} else {
		for i, s := range rep.NeedsAction {
			riskIcon := riskEmoji(s.Risk)
			outPrintf(w, "  %s  %s\n", st.bold(fmt.Sprintf("%d.", i+1)), st.bold(s.Title))
			outPrintf(w, "     %s %s  %s\n", riskIcon, st.dim(string(s.Risk)), st.dim(strings.Join(s.RuleIDs, ", ")))
			if s.Why != "" {
				for _, line := range wrapWords(s.Why, 62, "     ") {
					outPrintln(w, line)
				}
			}
			for _, line := range s.Do {
				outPrintf(w, "     → %s\n", line)
			}
			if s.Automate != "" {
				outPrintf(w, "     %s securemyvps: apply --dry-run --only %s\n", st.cyan("⚙"), strings.Join(s.RuleIDs, ","))
			}
			outPrintln(w)
		}
	}

	outPrintf(w, "  %s %s\n", st.cyan("📋"), st.bold("Copy block for an AI assistant (paste into ChatGPT, Claude, etc.)"))
	outPrintln(w, st.dim("  ─── begin copy ───"))
	writeLLMBlock(w, f, results, summary, st, false)
	outPrintln(w, st.dim("  ─── end copy ───"))
	writeStartHereSummary(w, f, rep, summary, st)
}

const quickStartMax = 5

func writeStartHereSummary(w io.Writer, f facts.Facts, rep guide.Report, summary checks.Summary, st style) {
	outPrintln(w)
	outPrintf(w, "  %s %s\n", st.bold("🏁"), st.bold("Start here if you want 100/100"))
	if summary.Score < 100 {
		outPrintf(w, "  %s Current score %d/100 — work top-down; re-run the audit after each disruptive change.\n",
			st.dim("→"), summary.Score)
	} else if summary.Score == 100 {
		outPrintf(w, "  %s Score is already 100/100 on scored checks — use the copy block above for optional baselines.\n", st.dim("→"))
	}

	n := 0
	if !f.Host.Root || summary.Skipped > 0 {
		n++
		outPrintf(w, "  %s %s\n", st.bold(fmt.Sprintf("%d.", n)), "Re-run the audit as root for full results")
		outPrintf(w, "     %s\n", st.dim("sudo curl -fsSL https://github.com/vpsinspect/vpsinspect/releases/latest/download/audit.sh | sudo bash"))
	}
	for _, s := range rep.NeedsAction {
		if n >= quickStartMax {
			break
		}
		n++
		outPrintf(w, "  %s %s\n", st.bold(fmt.Sprintf("%d.", n)), s.Title)
		if len(s.Do) > 0 {
			outPrintf(w, "     %s\n", st.dim(firstDoLine(s.Do)))
		}
	}
	if n == 0 {
		outPrintf(w, "  %s %s\n", st.dim("→"), "No scored fixes pending — expand coverage with sudo and optional --guide output.")
	}
	outPrintf(w, "  %s %s\n", st.dim("→"), "When done: re-run audit.sh or paste the copy block into any LLM for step-by-step help.")
	outPrintln(w)
}

func firstDoLine(do []string) string {
	if len(do) == 0 {
		return ""
	}
	return do[0]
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

	b.WriteString("\n## Instructions for the AI\n")
	b.WriteString("1. Ask me one short question about my stack (panel, Docker, Cloudflare, provider firewall) if needed.\n")
	b.WriteString("2. Walk me through the priority tasks above in order — one task at a time.\n")
	b.WriteString("3. Before any Disruptive step, tell me how to recover SSH access.\n")
	b.WriteString("4. End each task with the verify step, then tell me to re-run the audit command.\n")

	// LLM block: no ANSI, indented for terminal
	for _, line := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		outPrintf(w, "  %s\n", line)
	}
}

func writeActionPlanPlain(w io.Writer, f facts.Facts, results []checks.Result, summary checks.Summary) {
	st := style{on: false}
	writeActionPlan(w, f, results, summary, st)
}
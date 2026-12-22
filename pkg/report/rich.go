package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

const barWidth = 28

func renderRich(w io.Writer, f facts.Facts, results []checks.Result, s checks.Summary, opts Options) {
	st := style{on: opts.Color}

	pause := func(d time.Duration) {
		if opts.Animate {
			time.Sleep(d)
		}
	}

	outPrintln(w)
	title := "  📖  VPS security snapshot"
	if opts.Mode == ModePlan {
		title = "  🛡️  VPS hardening plan"
	}
	outPrintln(w, st.bold(title))
	outPrintln(w, st.dim("  ─────────────────────────────────────────────────────"))
	pause(60 * time.Millisecond)

	header := toolHeader()
	if opts.ToolLabel != "" {
		header = opts.ToolLabel
	}
	outPrintf(w, "\n  %s %s\n", st.cyan("🔍"), st.bold(header))
	outPrintf(w, "  %s %s\n", st.dim("🖥"), hostLine(f))
	if !f.Host.Root {
		outPrintf(w, "  %s %s\n", st.yellow("🔒"), st.dim("Running without root — some checks may be skipped."))
	}
	pause(80 * time.Millisecond)

	outPrintln(w)
	outPrintf(w, "  %s\n", st.bold("  Your score"))
	score := s.Score
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	outPrintf(w, "  %s  %s\n", scoreBar(score, opts.Color), st.bold(fmt.Sprintf("%d / 100", s.Score)))
	if s.Grade != "N/A" {
		outPrintf(w, "  %s  %s\n", gradeBadge(s.Grade, st), st.dim(gradeTagline(s.Grade)))
	} else {
		outPrintf(w, "  %s\n", st.dim("  Grade not available — not enough checks could be scored."))
	}
	if s.ScoreCapped {
		outPrintf(w, "  %s %s\n", st.yellow("⚠"), st.dim(s.CapReason))
	}
	pause(100 * time.Millisecond)

	outPrintln(w)
	outPrintf(w, "  %s\n", summaryChips(s, st))
	if s.Note != "" {
		outPrintf(w, "  %s %s\n", st.dim("ℹ"), st.dim(s.Note))
	}
	pause(80 * time.Millisecond)

	outPrintln(w)
	outPrintf(w, "  %s\n", st.bold("  Chapter by chapter"))
	outPrintln(w, st.dim("  ─────────────────────────────────────────────────────"))

	for i, r := range results {
		pause(45 * time.Millisecond)
		writeCheckCard(w, r, st)
		if i < len(results)-1 {
			outPrintln(w)
		}
	}

	if s.Skipped > 0 || s.Unknown > 0 {
		pause(60 * time.Millisecond)
		outPrintln(w)
		outPrintf(w, "  %s %s\n", st.yellow("💡"),
			st.dim("Re-run with sudo for a fuller picture: sudo vpsinspect"))
	}

	pause(80 * time.Millisecond)
	outPrintln(w)
	outPrintln(w, st.dim("  ─────────────────────────────────────────────────────"))
	if opts.Mode == ModePlan {
		outPrintf(w, "  %s %s\n", st.green("✓"), st.dim("Plan only — nothing on this server was changed yet."))
		writePlanAutomation(w, opts.PlanActions, st)
	} else {
		outPrintf(w, "  %s %s\n", st.green("✓"), st.dim("Read-only audit — nothing on this server was changed."))
	}
	pause(60 * time.Millisecond)
	writeActionPlan(w, f, results, s, st)
}

type style struct {
	on bool
}

func (s style) wrap(code, text string) string {
	if !s.on || text == "" {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

func (s style) bold(t string) string  { return s.wrap("1", t) }
func (s style) dim(t string) string   { return s.wrap("2", t) }
func (s style) cyan(t string) string  { return s.wrap("36", t) }
func (s style) green(t string) string { return s.wrap("32", t) }
func (s style) red(t string) string   { return s.wrap("31", t) }
func (s style) yellow(t string) string { return s.wrap("33", t) }

func scoreBar(score int, color bool) string {
	filled := (score * barWidth) / 100
	if filled > barWidth {
		filled = barWidth
	}
	if filled < 0 {
		filled = 0
	}
	empty := barWidth - filled
	bar := strings.Repeat("█", filled) + strings.Repeat("░", empty)
	if !color {
		return "  [" + bar + "]"
	}
	green := "\033[32m" + strings.Repeat("█", filled) + "\033[0m"
	dim := "\033[2m" + strings.Repeat("░", empty) + "\033[0m"
	return "  " + green + dim
}

func gradeBadge(grade string, st style) string {
	switch grade {
	case "A":
		return "  🌟 Grade " + st.green(grade)
	case "B":
		return "  🙂 Grade " + st.cyan(grade)
	case "C":
		return "  😐 Grade " + st.yellow(grade)
	case "D":
		return "  😬 Grade " + st.yellow(grade)
	case "F":
		return "  🚨 Grade " + st.red(grade)
	default:
		return "  Grade " + grade
	}
}

func gradeTagline(grade string) string {
	switch grade {
	case "A":
		return "Strong posture — keep monitoring and stay patched."
	case "B":
		return "Solid base — a few items worth tightening."
	case "C":
		return "Mixed — prioritize the failed checks below."
	case "D":
		return "Gaps to close before this box is production-ready."
	case "F":
		return "Treat urgent failures first, then re-audit."
	default:
		return ""
	}
}

func summaryChips(s checks.Summary, st style) string {
	parts := []string{
		fmt.Sprintf("✅ %d passed", s.Passed),
	}
	if s.Warnings > 0 {
		parts = append(parts, fmt.Sprintf("⚠️ %d warning", s.Warnings))
	}
	if s.Failed > 0 {
		parts = append(parts, fmt.Sprintf("❌ %d failed", s.Failed))
	}
	if s.NotApplicable > 0 {
		parts = append(parts, fmt.Sprintf("➖ %d n/a", s.NotApplicable))
	}
	if s.Skipped > 0 {
		parts = append(parts, fmt.Sprintf("🔒 %d skipped", s.Skipped))
	}
	if s.Unknown > 0 {
		parts = append(parts, fmt.Sprintf("❔ %d unknown", s.Unknown))
	}
	return st.dim("  " + strings.Join(parts, "   ·   "))
}

func statusIcon(status checks.Status) string {
	switch status {
	case checks.StatusPass:
		return "✅"
	case checks.StatusFail:
		return "❌"
	case checks.StatusWarn:
		return "⚠️"
	case checks.StatusNotApplicable:
		return "➖"
	case checks.StatusSkippedPrivilege:
		return "🔒"
	case checks.StatusUnknown:
		return "❔"
	default:
		return "•"
	}
}

func categoryIcon(category string) string {
	switch category {
	case "accounts":
		return "👤"
	case "firewall":
		return "🛡️"
	case "ssh":
		return "🔑"
	case "services":
		return "🗄️"
	case "updates":
		return "🔄"
	case "web":
		return "🌐"
	case "docker":
		return "🐳"
	case "auth":
		return "🛡️"
	case "monitoring":
		return "📡"
	default:
		return "📋"
	}
}

func writeCheckCard(w io.Writer, r checks.Result, st style) {
	icon := statusIcon(r.Status)
	cat := categoryIcon(r.Category)
	title := st.bold(r.Title)
	outPrintf(w, "\n  %s %s  %s\n", icon, cat, title)
	outPrintf(w, "     %s\n", st.dim(r.ID))

	line := wrapWords(r.Summary, 64, "     ")
	for _, l := range line {
		outPrintln(w, l)
	}

	if r.Status != checks.StatusPass {
		for _, ev := range r.Evidence {
			outPrintf(w, "     %s %s\n", st.dim("•"), ev)
		}
		if r.Recommendation != "" {
			outPrintf(w, "     %s %s\n", st.cyan("💡 Fix:"), r.Recommendation)
		}
	}
}

func wrapWords(text string, width int, indent string) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return []string{indent}
	}
	var lines []string
	var b strings.Builder
	b.WriteString(indent)
	lineLen := len(indent)
	for _, word := range words {
		add := len(word)
		if lineLen > len(indent) {
			add++
		}
		if lineLen+add > width && lineLen > len(indent) {
			lines = append(lines, b.String())
			b.Reset()
			b.WriteString(indent)
			lineLen = len(indent)
		}
		if lineLen > len(indent) {
			b.WriteByte(' ')
			lineLen++
		}
		b.WriteString(word)
		lineLen += len(word)
	}
	if b.Len() > 0 {
		lines = append(lines, b.String())
	}
	return lines
}
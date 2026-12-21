package report

import (
	"io"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func renderPlain(w io.Writer, f facts.Facts, results []checks.Result, s checks.Summary) {
	outPrintf(w, "%s\n", toolHeader())
	outPrintf(w, "Host: %s\n", hostLine(f))
	if !f.Host.Root {
		outPrintln(w, "Privilege: non-root (checks needing root data will be reported as SKIPPED_PRIVILEGE)")
	}
	writeScoreBlock(w, s)
	outPrintln(w)
	for _, r := range results {
		outPrintf(w, "%-18s %-12s %s\n", r.Status, r.ID, r.Title)
		outPrintf(w, "  %s\n", r.Summary)
		if r.Status != checks.StatusPass {
			for _, ev := range r.Evidence {
				outPrintf(w, "  - %s\n", ev)
			}
		}
		if r.Recommendation != "" && r.Status != checks.StatusPass {
			outPrintf(w, "  Fix: %s\n", r.Recommendation)
		}
		outPrintln(w)
	}
	if s.Skipped > 0 || s.Unknown > 0 {
		outPrintln(w, "Some checks could not be evaluated. Re-run as root (`sudo vpsinspect --json`) on a supported firewall backend for fuller results.")
		outPrintln(w)
	}
	writeActionPlanPlain(w, f, results, s)
	outPrintf(w, "%s\n", strings.Repeat("-", 72))
	outPrintln(w, "Read-only audit: no changes were made to this system.")
}

func writeScoreBlock(w io.Writer, s checks.Summary) {
	if s.Grade == "N/A" {
		outPrintf(w, "Score: %d/100 (N/A)\n", s.Score)
	} else {
		outPrintf(w, "Score: %d/100 (grade %s)\n", s.Score, s.Grade)
	}
	if s.ScoreCapped {
		outPrintf(w, "Score cap applied: %s\n", s.CapReason)
	}
	outPrintf(w, "Totals: %d passed, %d warning(s), %d failed, %d not applicable, %d skipped, %d unknown\n",
		s.Passed, s.Warnings, s.Failed, s.NotApplicable, s.Skipped, s.Unknown)
	if s.Note != "" {
		outPrintf(w, "Note: %s\n", s.Note)
	}
}
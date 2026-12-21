package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
)

func renderPlain(w io.Writer, f facts.Facts, results []checks.Result, s checks.Summary) {
	fmt.Fprintf(w, "%s\n", toolHeader())
	fmt.Fprintf(w, "Host: %s\n", hostLine(f))
	if !f.Host.Root {
		fmt.Fprintln(w, "Privilege: non-root (checks needing root data will be reported as SKIPPED_PRIVILEGE)")
	}
	writeScoreBlock(w, s)
	fmt.Fprintln(w)
	for _, r := range results {
		fmt.Fprintf(w, "%-18s %-12s %s\n", r.Status, r.ID, r.Title)
		fmt.Fprintf(w, "  %s\n", r.Summary)
		if r.Status != checks.StatusPass {
			for _, ev := range r.Evidence {
				fmt.Fprintf(w, "  - %s\n", ev)
			}
		}
		if r.Recommendation != "" && r.Status != checks.StatusPass {
			fmt.Fprintf(w, "  Fix: %s\n", r.Recommendation)
		}
		fmt.Fprintln(w)
	}
	if s.Skipped > 0 || s.Unknown > 0 {
		fmt.Fprintln(w, "Some checks could not be evaluated. Re-run as root (`sudo vpsinspect --json`) on a supported firewall backend for fuller results.")
		fmt.Fprintln(w)
	}
	writeActionPlanPlain(w, f, results, s)
	fmt.Fprintf(w, "%s\n", strings.Repeat("-", 72))
	fmt.Fprintln(w, "Read-only audit: no changes were made to this system.")
}

func writeScoreBlock(w io.Writer, s checks.Summary) {
	if s.Grade == "N/A" {
		fmt.Fprintf(w, "Score: %d/100 (N/A)\n", s.Score)
	} else {
		fmt.Fprintf(w, "Score: %d/100 (grade %s)\n", s.Score, s.Grade)
	}
	if s.ScoreCapped {
		fmt.Fprintf(w, "Score cap applied: %s\n", s.CapReason)
	}
	fmt.Fprintf(w, "Totals: %d passed, %d warning(s), %d failed, %d not applicable, %d skipped, %d unknown\n",
		s.Passed, s.Warnings, s.Failed, s.NotApplicable, s.Skipped, s.Unknown)
	if s.Note != "" {
		fmt.Fprintf(w, "Note: %s\n", s.Note)
	}
}
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/guide"
	"github.com/vpsinspect/vpsinspect/pkg/version"
)

type jsonReport struct {
	Tool    string          `json:"tool"`
	Version string          `json:"version"`
	Facts   facts.Facts     `json:"facts"`
	Checks  []checks.Result `json:"checks"`
	Summary checks.Summary  `json:"summary"`
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Bool("no-color", false, "disable color output (plain text is already uncoloured)")
	jsonOut := flag.Bool("json", false, "print facts, checks, and summary as JSON")
	guideOut := flag.Bool("guide", false, "print a prioritized hardening playbook after the audit")
	guideOnly := flag.Bool("guide-only", false, "print only the hardening playbook (no per-check audit lines)")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Version)
		return
	}

	collected, err := facts.Collect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: collect facts: %v\n", version.Name, err)
		os.Exit(1)
	}
	results := checks.Evaluate(collected)
	summary := checks.Summarize(results)

	if *jsonOut {
		rep := jsonReport{
			Tool:    version.Name,
			Version: version.Version,
			Facts:   collected,
			Checks:  results,
			Summary: summary,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(os.Stderr, "%s: encode json: %v\n", version.Name, err)
			os.Exit(1)
		}
		return
	}

	if *guideOnly {
		fmt.Print(guide.FormatText(guide.Build(collected, results, summary)))
		return
	}

	if !*guideOut {
		renderText(collected, results, summary)
		return
	}

	renderText(collected, results, summary)
	fmt.Println()
	fmt.Print(guide.FormatText(guide.Build(collected, results, summary)))
}

func renderText(f facts.Facts, results []checks.Result, s checks.Summary) {
	fmt.Printf("%s %s\n", version.Name, version.Version)
	hostLine := f.OS.Summary()
	if f.Host.Hostname != "" {
		hostLine = f.Host.Hostname + " (" + hostLine + ")"
	}
	fmt.Printf("Host: %s\n", hostLine)
	if !f.Host.Root {
		fmt.Println("Privilege: non-root (checks needing root data will be reported as SKIPPED_PRIVILEGE)")
	}
	if s.Grade == "N/A" {
		fmt.Printf("Score: %d/100 (N/A)\n", s.Score)
	} else {
		fmt.Printf("Score: %d/100 (grade %s)\n", s.Score, s.Grade)
	}
	if s.ScoreCapped {
		fmt.Printf("Score cap applied: %s\n", s.CapReason)
	}
	fmt.Printf("Totals: %d passed, %d warning(s), %d failed, %d not applicable, %d skipped, %d unknown\n",
		s.Passed, s.Warnings, s.Failed, s.NotApplicable, s.Skipped, s.Unknown)
	if s.Note != "" {
		fmt.Printf("Note: %s\n", s.Note)
	}
	fmt.Println()
	for _, r := range results {
		fmt.Printf("%-18s %-12s %s\n", r.Status, r.ID, r.Title)
		fmt.Printf("  %s\n", r.Summary)
		if r.Status != checks.StatusPass {
			for _, ev := range r.Evidence {
				fmt.Printf("  - %s\n", ev)
			}
		}
		if r.Recommendation != "" && r.Status != checks.StatusPass {
			fmt.Printf("  Fix: %s\n", r.Recommendation)
		}
		fmt.Println()
	}
	if s.Skipped > 0 || s.Unknown > 0 {
		fmt.Println("Some checks could not be evaluated. Re-run as root (`sudo vpsinspect --json`) on a supported firewall backend for fuller results.")
		fmt.Println()
	}
	fmt.Printf("%s\n", strings.Repeat("-", 72))
	fmt.Printf("Read-only audit: no changes were made to this system.\n")
}

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/vpsinspect/vpsinspect/pkg/checks"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/guide"
	"github.com/vpsinspect/vpsinspect/pkg/report"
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
	if len(os.Args) > 1 && os.Args[1] == "baseline" {
		os.Exit(cmdBaseline(os.Args[2:]))
	}

	showVersion := flag.Bool("version", false, "print version and exit")
	noColor := flag.Bool("no-color", false, "disable ANSI colors (emoji layout is kept on a terminal)")
	noAnimate := flag.Bool("no-animate", false, "disable progressive reveal between sections")
	plainOut := flag.Bool("plain", false, "legacy column layout for scripts (no emoji)")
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

	opts := report.DefaultOptions(os.Stdout, *noColor, *noAnimate)
	if *plainOut {
		opts.Plain = true
	}

	if !*guideOut {
		report.Render(os.Stdout, collected, results, summary, opts)
		return
	}

	report.Render(os.Stdout, collected, results, summary, opts)
	fmt.Println()
	fmt.Print(guide.FormatText(guide.Build(collected, results, summary)))
}

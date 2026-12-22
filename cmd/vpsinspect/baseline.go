package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/vpsinspect/vpsinspect/pkg/baseline"
	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/version"
)

func cmdBaseline(args []string) int {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage: %s baseline save|diff [-path FILE]\n", version.Name)
		return 2
	}
	fs := flag.NewFlagSet("baseline", flag.ExitOnError)
	path := fs.String("path", baseline.DefaultPath, "baseline file path")
	_ = fs.Parse(args[1:])
	sub := args[0]

	collected, err := facts.Collect()
	if err != nil {
		fmt.Fprintf(os.Stderr, "collect facts: %v\n", err)
		return 1
	}
	snap := baseline.FromFacts(collected)

	switch sub {
	case "save":
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "baseline save requires root (sudo)")
			return 1
		}
		if err := baseline.Save(*path, snap); err != nil {
			fmt.Fprintf(os.Stderr, "save baseline: %v\n", err)
			return 1
		}
		fmt.Printf("Baseline saved to %s (%d listeners, %d docker publishes)\n",
			*path, len(snap.Listeners), len(snap.DockerPub))
		return 0
	case "diff":
		saved, err := baseline.Load(*path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load baseline: %v\n", err)
			return 1
		}
		changes := baseline.Diff(saved, snap)
		if len(changes) == 0 {
			fmt.Println("No drift detected.")
			return 0
		}
		fmt.Println("Drift detected:")
		for _, c := range changes {
			fmt.Println(" ", c)
		}
		return 1
	default:
		fmt.Fprintf(os.Stderr, "unknown baseline command: %s\n", sub)
		return 2
	}
}
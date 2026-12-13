package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/vpsinspect/vpsinspect/pkg/facts"
	"github.com/vpsinspect/vpsinspect/pkg/version"
)

type jsonReport struct {
	Tool    string      `json:"tool"`
	Version string      `json:"version"`
	Facts   facts.Facts `json:"facts"`
}

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Bool("no-color", false, "disable color output (reserved)")
	jsonOut := flag.Bool("json", false, "print collected facts as JSON")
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

	if *jsonOut {
		rep := jsonReport{
			Tool:    version.Name,
			Version: version.Version,
			Facts:   collected,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(os.Stderr, "%s: encode json: %v\n", version.Name, err)
			os.Exit(1)
		}
		return
	}

	fmt.Println(collected.OS.Summary())
}
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/RauhoferE/polygo/internal/input"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "analyze" {
		usage()
	}
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	trivy := fs.String("trivy", "", "path to a Trivy JSON report")
	vulndb := fs.String("vulndb", "https://vuln.go.dev", "vulndb URL or file:// snapshot")
	fs.Parse(os.Args[2:])
	if fs.NArg() != 1 {
		usage()
	}

	mods, err := input.LoadModules(context.Background(), fs.Arg(0))
	if err != nil {
		fatal(err)
	}
	fmt.Println("module:", fs.Arg(0), "trivy:", *trivy, "vulndb:", *vulndb)
	fmt.Println("resolved modules:", len(mods))

	if *trivy != "" {
		findings, err := input.LoadFindings(input.Trivy{}, *trivy)
		if err != nil {
			fatal(err)
		}
		mismatches := input.CrossCheck(mods, findings)
		fmt.Printf("findings: %d, not matching the module graph: %d\n", len(findings), len(mismatches))
		for _, m := range mismatches {
			f := m.Finding
			fmt.Fprintf(os.Stderr, "warning: %s: %s in %s@%s: %s\n", f.Scanner, f.ReportedID, f.Module, f.Version, m.Reason)
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: analyze [flags] <module-dir>")
	os.Exit(2)
}

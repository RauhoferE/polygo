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
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Println("module:", fs.Arg(0), "trivy:", *trivy, "vulndb:", *vulndb)
	fmt.Println("resolved modules:", len(mods))
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: analyze [flags] <module-dir>")
	os.Exit(2)
}

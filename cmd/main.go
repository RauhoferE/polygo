package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "analyze" {
		fmt.Fprintln(os.Stderr, "usage: analyze [flags] <module-dir>")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	trivy := fs.String("trivy", "", "path to a Trivy JSON report")
	vulndb := fs.String("vulndb", "https://vuln.go.dev", "vulndb URL or file:// snapshot")
	fs.Parse(os.Args[2:])
	fmt.Println("module:", fs.Arg(0), "trivy:", *trivy, "vulndb:", *vulndb)
}

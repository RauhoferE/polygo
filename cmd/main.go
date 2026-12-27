package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/RauhoferE/polygo/internal/callgraph"
	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/input"
	"github.com/RauhoferE/polygo/internal/model"
	"github.com/RauhoferE/polygo/internal/reach"
	"github.com/RauhoferE/polygo/internal/sampling"
	"github.com/RauhoferE/polygo/internal/vulndb"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "analyze" {
		usage()
	}
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	trivy := fs.String("trivy", "", "path to a Trivy JSON report")
	vulndbURL := fs.String("vulndb", vulndb.DefaultURL, "vulndb URL or file:///path/to/snapshot")
	verbose := fs.Bool("v", false, "list samples, dead files, files that were not analysed and symbols that are never present or not declared")
	fs.Parse(os.Args[2:])
	if fs.NArg() != 1 {
		usage()
	}

	ctx := context.Background()
	db, err := vulndb.Open(*vulndbURL)
	if err != nil {
		fatal(err)
	}
	dbModified, err := db.Modified(ctx)
	if err != nil {
		fatal(err)
	}

	mods, err := input.LoadModules(ctx, fs.Arg(0))
	if err != nil {
		fatal(err)
	}
	fmt.Println("module:", fs.Arg(0), "trivy:", *trivy)
	fmt.Println("vulndb:", *vulndbURL, "modified:", dbModified.Format(time.RFC3339))
	fmt.Println("resolved modules:", len(mods))

	files, warnings, err := constraints.Extract(mods)
	if err != nil {
		fatal(err)
	}
	table, err := constraints.NewTable(files)
	if err != nil {
		fatal(err)
	}
	fmt.Println("user tags:", len(table.UserTags()))
	ports, err := constraints.LoadPorts(ctx)
	if err != nil {
		fatal(err)
	}
	table.Restrict(constraints.Toolchain(table.Logic, table.Registry, ports))
	fmt.Printf("toolchain rules: %d platforms, %d BDD nodes\n", len(ports), table.Logic.Size(table.Valid))
	dead := table.With(constraints.Dead)
	mixed := table.With(constraints.Mixed)
	fmt.Printf("go files: %d, unconditional: %d, conditional: %d, dead: %d, only in builds that mix packages: %d\n", len(files),
		len(table.With(constraints.Unconditional)), len(table.With(constraints.Conditional)), len(dead), len(mixed))
	if *verbose {
		for _, f := range dead {
			fmt.Printf("  dead: %s/%s: %s\n", f.Module, f.Path, f.Constraint())
		}
		for _, f := range mixed {
			fmt.Printf("  mixed: %s/%s (package %s): %s\n", f.Module, f.Path, f.Name, f.Constraint())
		}
	}
	closure := constraints.NewImportGraph(table).Closure(mods[0].Path) // the main module is first
	fmt.Printf("main packages: %d, packages in the import closure: %d\n", len(closure.Roots), len(closure.Packages()))
	if closure.Library {
		fmt.Fprintln(os.Stderr, "warning: the module has no main package, starting from all its packages")
	}
	if *verbose {
		for _, p := range closure.Missing {
			fmt.Println("  imported, but not found:", p)
		}
	}
	conditional := closure.Files(table, constraints.Conditional)
	gccgo := callgraph.HasGccgo()
	coverage, err := sampling.Cover(table, conditional, gccgo)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("samples: %d, conditional files in the closure: %d, covered: %d, uncovered: %d\n",
		len(coverage.Samples), len(conditional), coverage.Covered, len(coverage.Uncovered))
	if *verbose {
		for i, s := range coverage.Samples {
			fmt.Printf("  sample %d: %d files: %s\n", i+1, len(s.Files), s.Vector)
		}
	}
	analysable := append(closure.Files(table, constraints.Unconditional), conditional...)
	tracker := callgraph.NewTracker(table, mods, analysable)
	// Of the files that are not dead, only those that need gccgo can be uncovered.
	tracker.Skip(coverage.Uncovered, model.FailureCompiler, callgraph.ErrNoGccgo.Error())
	samples := coverage.Samples // of both passes, with the numbers the tracker uses
	load := func(from int) {
		for i, s := range samples[from:] {
			n := from + i + 1
			fmt.Fprintf(os.Stderr, "loading sample %d of %d\n", n, len(samples))
			loaded, err := callgraph.Load(ctx, mods[0].Dir, s.Vector, tracker.Packages(s.Config))
			tracker.Add(s.Config, loaded, err)
			if err != nil {
				if *verbose {
					fmt.Printf("  sample %d: not loaded: %v\n", n, err)
				}
				continue
			}
			graph := callgraph.Build(loaded, tracker.Conditional()) // to be exported here (FR14), as only one fits in memory
			if *verbose {
				fmt.Printf("  sample %d: loaded packages: %d, failed: %d\n", n, len(loaded.Packages), len(loaded.Failed))
				if graph != nil {
					edges := 0
					for _, node := range graph.Calls.Nodes {
						edges += len(node.Out)
					}
					fmt.Printf("  sample %d: call graph: %d functions, %d edges\n", n, len(graph.Calls.Nodes), edges)
				}
			}
		}
	}
	load(0)
	if open := tracker.Open(); len(open) > 0 {
		retry, err := sampling.Retry(table, open, tracker.Failed(), gccgo)
		if err != nil {
			fatal(err)
		}
		done := len(samples)
		samples = append(samples, retry...)
		if *verbose {
			for i, s := range retry {
				fmt.Printf("  sample %d: %d files: %s\n", done+i+1, len(s.Files), s.Vector)
			}
		}
		load(done)
		fmt.Printf("second pass: %d files not loaded, %d more samples, %d files recovered\n",
			len(open), len(retry), len(open)-len(tracker.Open()))
	}
	notAnalysed := tracker.NotAnalysed()
	reasons := map[model.FailureKind]int{} // a file can have several
	for _, f := range notAnalysed {
		kinds := map[model.FailureKind]bool{}
		for _, r := range f.Reasons {
			kinds[r.Kind] = true
			if *verbose {
				fmt.Printf("  not analysed: %s/%s: %s: %s\n", f.Module, f.Path, r.Kind, r.Message)
			}
		}
		for kind := range kinds {
			reasons[kind]++
		}
	}
	fmt.Printf("files in the closure: %d, not analysed: %d (cgo: %d, go generate: %d, compiler: %d, other: %d)\n",
		len(analysable), len(notAnalysed), reasons[model.FailureCgo], reasons[model.FailureGenerate],
		reasons[model.FailureCompiler], reasons[model.FailureOther])
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning: ignored", w)
	}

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

		results, stdlib, err := vulndb.MapFindings(ctx, db, findings)
		if err != nil {
			fatal(err)
		}
		if err := vulndb.AddSymbols(ctx, db, results); err != nil {
			fatal(err)
		}
		for _, w := range reach.MarkNeverPresent(table, closure, mods, results) {
			fmt.Fprintln(os.Stderr, "warning:", w)
		}
		count := map[model.Class]int{}
		symbols, absent, undeclared := 0, 0, 0
		for _, r := range results {
			count[r.Class]++
			for _, s := range r.Symbols {
				symbols++
				switch {
				case s.Class == model.NeverPresent:
					absent++
				case s.Reason == reach.NotDeclared:
					undeclared++
				default:
					continue
				}
				if *verbose {
					fmt.Printf("  %s %s.%s: %s\n", s.GoID, s.Package, s.Symbol, s.Reason)
				}
			}
		}
		fmt.Printf("vulnerable symbols: %d, never present: %d, not declared in this version: %d\n", symbols, absent, undeclared)
		fmt.Println("issues to analyse:", count[model.ClassUnknown])
		fmt.Println("never present:", count[model.NeverPresent])
		fmt.Println("no data:", count[model.NoData])
		fmt.Println("no Go vulnerability:", count[model.NoGoVuln])
		fmt.Println("not affected (version):", count[model.NotAffected])
		fmt.Println("excluded: standard library:", stdlib)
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

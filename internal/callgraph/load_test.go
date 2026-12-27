package callgraph

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
	"github.com/RauhoferE/polygo/internal/sampling"
)

const app = "example.com/app"

func writeModule(t *testing.T, files map[string]string) (dir string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files["go.mod"] = "module " + app + "\n\ngo 1.27\n"
	for name, src := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// host is a configuration for the platform the tests run on.
func host(cgo bool, tags ...string) model.BuildVector {
	return model.BuildVector{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, CGO: cgo, Compiler: "gc", Tags: tags}
}

func load(t *testing.T, dir string, v model.BuildVector, paths ...string) *Loaded {
	t.Helper()
	l, err := Load(t.Context(), dir, v, paths)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// own returns the packages of the test module that were loaded, without the prefix.
func own(l *Loaded) []string {
	var paths []string
	for _, p := range l.Packages {
		if rest, ok := strings.CutPrefix(p.PkgPath, app+"/"); ok {
			paths = append(paths, rest)
		}
	}
	return paths
}

// environment has packages that fail because of the environment, and others that import
// them.
func environment() map[string]string {
	return map[string]string{
		"cgo/c.go":  "package cgo\n\n// int f(void) { return 1; }\nimport \"C\"\n\nfunc F() int { return int(C.f()) }\n",
		"cgo/go.go": "package cgo\n\nfunc G() int { return F() }\n",
		"gen/g.go": `package gen

//go:generate stringer -type=T

type T int

func F() string { return generated() }
func Hidden() Missing { return nil }
`,
		"embed/e.go":     "package embed\n\nimport _ \"embed\"\n\n//go:generate make data.txt\n\n//go:embed data.txt\nvar S string\n",
		"method/m.go":    "package method\n\n//go:generate stringer -type=T\n\ntype T int\n\nfunc F(t T) string { return t.String() }\n",
		"usecgo/u.go":    "package usecgo\n\nimport \"example.com/app/cgo\"\n\nfunc F() int { return cgo.F() + cgo.G() }\n",
		"usegen/u.go":    "package usegen\n\nimport \"example.com/app/gen\"\n\nfunc F() string { return gen.F() }\n",
		"needsgen/n.go":  "package needsgen\n\nimport g \"example.com/app/gen\"\n\nfunc F() string { return g.Generated() }\n",
		"needstype/n.go": "package needstype\n\nimport \"example.com/app/gen\"\n\nfunc F() int { x := gen.Hidden(); return x.Len() }\n",
		"mixed/m.go":     "package mixed\n\n// int f(void) { return 1; }\nimport \"C\"\n\nimport \"example.com/app/gen\"\n\nfunc F() string { C.f(); return gen.F() }\n",
		"plain/p.go":     "package plain\n\nimport \"strings\"\n\nfunc F() string { return strings.ToUpper(\"a\") }\n",
		"cmd/main.go":    "package main\n\nimport (\n\t\"example.com/app/plain\"\n\t\"example.com/app/usecgo\"\n\t\"example.com/app/usegen\"\n)\n\nfunc main() { println(plain.F(), usecgo.F(), usegen.F()) }\n",
	}
}

var environmentPaths = []string{
	app + "/cmd", app + "/embed", app + "/method", app + "/needsgen", app + "/needstype", app + "/cgo", app + "/gen", app + "/mixed",
}

// TestEnvironment has no C compiler and no generated files.
func TestEnvironment(t *testing.T) {
	dir := writeModule(t, environment())
	t.Setenv("CC", filepath.Join(dir, "no-compiler"))
	l := load(t, dir, host(true), environmentPaths...)

	// The rest is still there, including packages that import failed ones.
	if got, want := own(l), []string{"cmd", "plain", "usecgo", "usegen"}; !slices.Equal(got, want) {
		t.Errorf("loaded %v, want %v", got, want)
	}
	type failure struct {
		kind    model.FailureKind
		message string // part of it
		cause   string
	}
	want := map[string]failure{
		"runtime/cgo":      {model.FailureCgo, "no-compiler\" not found", ""},
		app + "/cgo":       {model.FailureCgo, "no-compiler\" not found", "runtime/cgo"},
		app + "/mixed":     {model.FailureCgo, "no-compiler\" not found", "runtime/cgo"},
		app + "/gen":       {model.FailureGenerate, "undefined: ", ""},
		app + "/embed":     {model.FailureGenerate, "pattern data.txt: no matching files found", ""},
		app + "/method":    {model.FailureGenerate, "t.String undefined", ""},
		app + "/needsgen":  {model.FailureGenerate, "undefined: ", app + "/gen"},
		app + "/needstype": {model.FailureGenerate, "undefined: ", app + "/gen"},
	}
	for _, f := range l.Failures {
		w, ok := want[f.Package]
		if !ok {
			if strings.HasPrefix(f.Package, app) {
				t.Errorf("unexpected failure %+v", f)
			}
			continue
		}
		delete(want, f.Package)
		if f.Kind != w.kind || !strings.Contains(f.Message, w.message) || f.Cause != w.cause || !f.Kind.Environmental() {
			t.Errorf("got %+v, want %+v", f, w)
		}
	}
	for path := range want {
		t.Errorf("%s did not fail", path)
	}

	// The rest can be analysed, up to the calls of failed packages.
	prog := buildSSA(l)
	for _, p := range l.Packages {
		if p.PkgPath == app+"/cmd" {
			if main := prog.Package(p.Types).Func("main"); main == nil || len(main.Blocks) == 0 {
				t.Error("main has no body")
			}
		}
	}
}

func TestCgo(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("no gcc")
	}
	dir := writeModule(t, environment())
	l := load(t, dir, host(true), app+"/usecgo")
	if got, want := own(l), []string{"cgo", "usecgo"}; !slices.Equal(got, want) || len(l.Failures) > 0 {
		t.Errorf("loaded %v, want %v, failures %v", got, want, l.Failures)
	}
	buildSSA(l)
}

// TestOther has failures that are not caused by the environment.
func TestOther(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"nogenerate/a.go": "package nogenerate\n\nfunc F() { missing() }\n",
		// The function exists, but not in this configuration.
		"excluded/a.go":      "package excluded\n\n//go:generate stringer -type=T\n\nfunc F() { onlyWithTag() }\n",
		"excluded/b.go":      "//go:build sometag\n\npackage excluded\n\nfunc onlyWithTag() {}\n",
		"mismatch/a.go":      "package mismatch\n\n//go:generate stringer -type=T\n\nvar X int = \"a\"\n",
		"syntax/a.go":        "package syntax\n\nfunc F( {\n",
		"names/a.go":         "package a\n",
		"names/b.go":         "package b\n",
		"nopackage/a.go":     "package nopackage\n\nimport \"example.com/none\"\n\nfunc F() { none.F() }\n",
		"badcgo/a.go":        "package badcgo\n\nimport \"C\"\n",
		"badcgo/b.go":        "package other\n",
		"gen/a.go":           "package gen\n\n//go:generate stringer -type=T\n\nfunc F() { generated() }\n",
		"ownmistake/a.go":    "package ownmistake\n\nimport \"example.com/app/gen\"\n\nfunc F() int { gen.F(); return \"a\" }\n",
		"onlywindows/a.go":   "//go:build sometag\n\npackage onlywindows\n\nfunc F() {}\n",
		"useswindows/a.go":   "package useswindows\n\nimport \"example.com/app/onlywindows\"\n\nfunc F() { onlywindows.F() }\n",
		"undeclareddep/a.go": "package undeclareddep\n\nimport \"example.com/app/fine\"\n\nfunc F() { fine.Missing() }\n",
		"fine/a.go":          "package fine\n",
	})
	want := map[string]struct{ message, cause string }{
		"nogenerate":    {"undefined: missing", ""},
		"excluded":      {"undefined: onlyWithTag", ""},
		"mismatch":      {"cannot use \"a\"", ""},
		"syntax":        {"expected ')'", ""},
		"names":         {"found packages a (a.go) and b (b.go)", ""},
		"nopackage":     {"example.com/none", ""},
		"badcgo":        {"found packages", ""},
		"ownmistake":    {"cannot use \"a\"", ""},
		"useswindows":   {"build constraints exclude all Go files", app + "/onlywindows"},
		"undeclareddep": {"undefined: fine.Missing", ""},
	}
	var paths []string
	for path := range want {
		paths = append(paths, app+"/"+path)
	}
	l := load(t, dir, host(true), paths...)
	for _, f := range l.Failures {
		path := strings.TrimPrefix(f.Package, app+"/")
		w, ok := want[path]
		if !ok {
			continue
		}
		delete(want, path)
		if path == "nopackage" {
			f.Cause = "" // the missing package
		}
		if f.Kind != model.FailureOther || !strings.Contains(f.Message, w.message) || f.Cause != w.cause {
			t.Errorf("got %+v, want %+v", f, w)
		}
	}
	for path := range want {
		t.Errorf("%s did not fail", path)
	}
	if got, want := own(l), []string{"fine"}; !slices.Equal(got, want) {
		t.Errorf("loaded %v, want %v", got, want)
	}
}

func TestImportCycle(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"a/a.go":     "package a\n\nimport _ \"example.com/app/b\"\n",
		"b/b.go":     "package b\n",
		"b/tag.go":   "//go:build cycle\n\npackage b\n\nimport _ \"example.com/app/a\"\n",
		"c/c.go":     "package c\n",
		"names/a.go": "package a\n",
		"names/b.go": "package b\n",
	})
	paths := []string{app + "/a", app + "/b", app + "/c"}
	if l := load(t, dir, host(false), paths...); !slices.Equal(own(l), []string{"a", "b", "c"}) {
		t.Errorf("loaded %v without the cycle", own(l))
	}
	l := load(t, dir, host(false, "cycle"), append(paths, app+"/names")...)
	if len(l.Packages) > 0 || len(l.Failures) != len(l.Failed) {
		t.Errorf("%d packages loaded with a cycle, %d failures for %d", len(l.Packages), len(l.Failures), len(l.Failed))
	}
	for _, f := range l.Failures {
		want := "import cycle in this configuration"
		if f.Package == app+"/names" {
			want = "found packages"
		}
		if f.Kind != model.FailureOther || !strings.Contains(f.Message, want) {
			t.Errorf("got %+v, want %q", f, want)
		}
	}
}

func TestLoadConfiguration(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"p/p.go":             "package p\n",
		"p/p_windows.go":     "package p\n",
		"p/foo.go":           "//go:build foo\n\npackage p\n",
		"p/bar.go":           "//go:build bar\n\npackage p\n",
		"p/v3.go":            "//go:build amd64.v3\n\npackage p\n",
		"p/nojson.go":        "//go:build !goexperiment.jsonv2\n\npackage p\n",
		"vendor/x/x.go":      "package x\n",
		"vendor/modules.txt": "",
	})
	t.Setenv("GOFLAGS", "-tags=bar")
	t.Setenv("GOAMD64", "v1")
	v := model.BuildVector{GOOS: "windows", GOARCH: "amd64", Compiler: "gc", Tags: []string{"foo"},
		Env: map[string]string{"GOAMD64": "v3", "GOEXPERIMENT": "nojsonv2"}}
	files := func(v model.BuildVector) []string {
		l := load(t, dir, v, app+"/p")
		var names []string
		for _, p := range l.Packages {
			if p.PkgPath == app+"/p" {
				for _, f := range p.GoFiles {
					names = append(names, filepath.Base(f))
				}
			}
		}
		slices.Sort(names)
		return names
	}
	if got, want := files(v), []string{"foo.go", "nojson.go", "p.go", "p_windows.go", "v3.go"}; !slices.Equal(got, want) {
		t.Errorf("files %v, want %v", got, want)
	}
	if got, want := files(model.BuildVector{GOOS: "linux", GOARCH: "amd64", Compiler: "gc"}), []string{"p.go"}; !slices.Equal(got, want) {
		t.Errorf("files %v, want %v", got, want)
	}
}

func TestLoadErrors(t *testing.T) {
	if l := load(t, t.TempDir(), host(false)); len(l.Packages)+len(l.Failed) > 0 {
		t.Error("packages without a path")
	}
	if _, err := Load(t.Context(), filepath.Join(t.TempDir(), "none"), host(false), []string{app}); err == nil {
		t.Error("no error for a missing directory")
	}
	t.Setenv("GCCGO", filepath.Join(t.TempDir(), "none"))
	v := host(false)
	v.Compiler = "gccgo"
	if _, err := Load(t.Context(), t.TempDir(), v, []string{app}); !errors.Is(err, ErrNoGccgo) {
		t.Errorf("got error %v, want ErrNoGccgo", err)
	}
}

// TestTracker loads several samples and checks what is not analysed in the end.
func TestTracker(t *testing.T) {
	files := environment()
	files["plain/tag.go"] = "//go:build foo\n\npackage plain\n"
	files["plain/gccgo.go"] = "//go:build gccgo\n\npackage plain\n"
	files["plain/both.go"] = "//go:build gccgo || foo\n\npackage plain\n"
	files["plain/never.go"] = "//go:build bar\n\npackage plain\n" // in no sample
	files["broken/tag.go"] = "//go:build foo\n\npackage broken\n\nfunc F() int { return 1 }\n"
	files["broken/b.go"] = "package broken\n\nfunc G() int { return F() }\n" // only builds with the tag
	dir := writeModule(t, files)
	t.Setenv("CC", filepath.Join(dir, "no-compiler"))
	t.Setenv("GCCGO", filepath.Join(dir, "no-gccgo"))

	mods := []model.Module{{Path: app, Dir: dir, Main: true}}
	found, warnings, err := constraints.Extract(mods)
	if err != nil || len(warnings) > 0 {
		t.Fatal(err, warnings)
	}
	table, err := constraints.NewTable(found)
	if err != nil {
		t.Fatal(err)
	}
	tr := NewTracker(table, mods, table.Files)
	for _, s := range []struct {
		compiler string
		tags     []string
	}{{"gccgo", nil}, {"gc", nil}, {"gc", []string{"foo"}}} {
		v := host(true, s.tags...)
		v.Compiler = s.compiler
		config := append(logic.Model{v.GOOS, v.GOARCH, "cgo", s.compiler}, s.tags...)
		l, err := Load(t.Context(), dir, v, tr.Packages(config))
		tr.Add(config, l, err)
	}

	for path, want := range map[string][]int{
		"cmd/main.go": {1, 2}, "plain/p.go": {1, 2}, "plain/tag.go": {2}, "plain/both.go": {2}, "broken/b.go": {2}, "broken/tag.go": {2},
		"plain/gccgo.go": nil, "plain/never.go": nil, "cgo/c.go": nil, "gen/g.go": nil, "none.go": nil,
	} {
		if got := tr.LoadedIn(app, path); !slices.Equal(got, want) {
			t.Errorf("%s loaded in %v, want %v", path, got, want)
		}
	}

	kinds := map[string][]model.FailureKind{}
	for _, n := range tr.NotAnalysed() {
		kinds[n.Path] = []model.FailureKind{}
		for _, r := range n.Reasons {
			kinds[n.Path] = append(kinds[n.Path], r.Kind)
			if want := app + "/" + filepath.Dir(n.Path); r.Package != want || r.Message == "" {
				t.Errorf("%s: reason %+v, want one for %s", n.Path, r, want)
			}
		}
	}
	const cgo, generate, compiler = model.FailureCgo, model.FailureGenerate, model.FailureCompiler
	want := map[string][]model.FailureKind{
		"cgo/c.go": {compiler, cgo}, "cgo/go.go": {compiler, cgo}, "mixed/m.go": {compiler, cgo},
		"gen/g.go": {compiler, generate}, "embed/e.go": {compiler, generate}, "method/m.go": {compiler, generate},
		"needsgen/n.go": {compiler, generate}, "needstype/n.go": {compiler, generate},
		"plain/gccgo.go": {compiler}, "plain/never.go": {},
	}
	if !reflect.DeepEqual(kinds, want) {
		t.Errorf("not analysed:\n got %v\nwant %v", kinds, want)
	}
}

// TestNoInvalidTypes checks that intact packages are not mistaken for ones that use
// something of a failed package.
func TestNoInvalidTypes(t *testing.T) {
	dir := writeModule(t, map[string]string{"p/p.go": `package p

import (
	_ "encoding/json"
	_ "go/types"
	_ "maps"
	_ "net/http"
	_ "slices"
)

type Number interface{ ~int | ~float64 }

func Sum[T Number](xs ...T) (s T) {
loop:
	for i := range xs {
		if len(xs) == i {
			break loop
		}
		s += xs[i]
	}
	return s
}

type List[K comparable, V any] map[K][]V

func (l List[K, V]) Add(k K, v V) { l[k] = append(l[k], v) }

func F(x any) {
	switch y := x.(type) {
	case nil:
		_ = y
	case int, string:
		println(y, Sum[int](1), iota0)
	}
	_ = struct{ a int }{a: 1}
	List[string, int]{}.Add("", 1)
}

const iota0 = iota
`})
	l := load(t, dir, host(false), app+"/p")
	if len(l.Failures) > 0 || len(l.Packages) < 100 {
		t.Fatalf("%d packages, failures %v", len(l.Packages), l.Failures)
	}
	for _, p := range l.Packages {
		if hasInvalidTypes(p) {
			t.Errorf("%s has invalid types", p.PkgPath)
		}
	}
}

// The same failure has to give the same message in every run.
func TestFirstLine(t *testing.T) {
	tmp := filepath.Clean(os.TempDir())
	for _, tt := range []struct{ message, want string }{
		{"# example.com/p\np.c: In function ‘f’:\np.c:3:2: error: unknown type\nmore", "p.c:3:2: error: unknown type"},
		{"# runtime/cgo\n" + tmp + "/ccDhilTP.s: Assembler messages:\n" + tmp + "/ccDhilTP.s:12: Error: no such instruction", "<temporary file>.s:12: Error: no such instruction"},
		{"cannot open " + tmp + "/go-build123456/b001/_cgo_.o", "cannot open <temporary file>/b001/_cgo_.o"},
		{tmp + "/project/cc.go:1:1: undefined: x", tmp + "/project/cc.go:1:1: undefined: x"},
		{"\nfailed:\n", "failed:"},
		{"", ""},
	} {
		if got := firstLine(tt.message); got != tt.want {
			t.Errorf("firstLine(%q) = %q, want %q", tt.message, got, tt.want)
		}
	}
}

// TestSecondPass has files that are only in samples that fail because of other files.
func TestSecondPass(t *testing.T) {
	const arm64 = "//go:build linux && !android && arm64\n\npackage "
	dir := writeModule(t, map[string]string{
		"p/gccgo.go": "//go:build gccgo\n\npackage p\n",
		"p/a.go":     "//go:build ignore\n\npackage p\n",
		"p/bsd.go":   "//go:build openbsd\n\npackage p\n\nimport _ \"net\"\n", // with a.go
		"p/p.go":     "package p\n",
		"c/arm64.go": arm64 + "c\n", // with cgo.go
		"c/cgo.go":   arm64 + "c\n\nimport \"C\"\n",
		"g/gen.go":   "//go:build linux && !android && arm64 && !foo\n\npackage g\n\n//go:generate stringer\n\nvar _ = missing\n",
	})
	t.Setenv("CC", filepath.Join(dir, "no-compiler"))
	t.Setenv("GCCGO", filepath.Join(dir, "no-gccgo"))
	mods := []model.Module{{Path: app, Dir: dir, Main: true}}
	found, warnings, err := constraints.Extract(mods)
	if err != nil || len(warnings) > 0 {
		t.Fatal(err, warnings)
	}
	table, err := constraints.NewTable(found)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := constraints.LoadPorts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	table.Restrict(constraints.Toolchain(table.Logic, table.Registry, ports))

	tr := NewTracker(table, mods, table.Files)
	pass := func(samples []sampling.Sample) (open []string) {
		for _, s := range samples {
			l, err := Load(t.Context(), dir, s.Vector, tr.Packages(s.Config))
			tr.Add(s.Config, l, err)
		}
		for _, f := range tr.Open() {
			open = append(open, filepath.Base(f.Path))
		}
		return open
	}
	first, err := sampling.Cover(table, table.With(constraints.Conditional), HasGccgo())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range first.Samples {
		if s.Vector.Compiler != "gc" {
			t.Errorf("sample %s, but there is no gccgo", s.Vector)
		}
	}
	tr.Skip(first.Uncovered, model.FailureCompiler, ErrNoGccgo.Error())
	if got, want := pass(first.Samples), []string{"arm64.go", "cgo.go", "gen.go", "a.go", "bsd.go", "gccgo.go"}; !slices.Equal(got, want) {
		t.Fatalf("after the first pass %v are open, want %v", got, want)
	}
	second, err := sampling.Retry(table, tr.Open(), tr.Failed(), HasGccgo())
	if err != nil {
		t.Fatal(err)
	}
	// Nothing is tried again for cgo.go and gen.go.
	var vectors []string
	for _, s := range second {
		vectors = append(vectors, fmt.Sprintf("%s/%s cgo=%t %v", s.Vector.GOOS, s.Vector.GOARCH, s.Vector.CGO, s.Vector.Tags))
	}
	if want := []string{"linux/arm64 cgo=false []", "openbsd/amd64 cgo=false []"}; !slices.Equal(vectors, want) {
		t.Errorf("second pass %v, want %v", vectors, want)
	}
	if got, want := pass(second), []string{"cgo.go", "gen.go", "a.go", "gccgo.go"}; !slices.Equal(got, want) {
		t.Errorf("after the second pass %v are open, want %v", got, want)
	}
	for _, f := range tr.NotAnalysed() {
		want := map[string]model.FailureKind{
			"cgo.go": model.FailureCgo, "gen.go": model.FailureGenerate, "gccgo.go": model.FailureCompiler, "a.go": model.FailureOther,
		}[filepath.Base(f.Path)]
		if len(f.Reasons) == 0 || f.Reasons[0].Kind != want {
			t.Errorf("%s: reasons %v, want %s", f.Path, f.Reasons, want)
		}
	}
}

// TestFailedBuild checks in which other configurations a package counts as failed.
func TestFailedBuild(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"broken/b.go":  "package broken\n\nimport \"example.com/app/dep\"\n\nvar _ = dep.X\n",
		"broken/t.go":  "//go:build own\n\npackage broken\n",
		"dep/d.go":     "package dep\n",
		"dep/x.go":     "//go:build dep\n\npackage dep\n\nvar X int\n",
		"gen/g.go":     "package gen\n\n//go:generate stringer\n\nvar _ = missing\n",
		"gen/t.go":     "//go:build own\n\npackage gen\n",
		"cgo/c.go":     "package cgo\n\nimport \"C\"\n",
		"other/tag.go": "//go:build other\n\npackage other\n",
	})
	t.Setenv("CC", filepath.Join(dir, "no-compiler"))
	mods := []model.Module{{Path: app, Dir: dir, Main: true}}
	found, _, err := constraints.Extract(mods)
	if err != nil {
		t.Fatal(err)
	}
	table, err := constraints.NewTable(found)
	if err != nil {
		t.Fatal(err)
	}
	tr := NewTracker(table, mods, table.Files)
	v := model.BuildVector{GOOS: "linux", GOARCH: "amd64", CGO: true, Compiler: "gc"}
	config := logic.Model{"linux", "amd64", "cgo", "gc"}
	l, err := Load(t.Context(), dir, v, tr.Packages(config))
	tr.Add(config, l, err)

	// Without a known reason, the whole sample counts.
	whole := NewTracker(table, mods, table.Files)
	whole.Add(config, nil, errors.New("test"))

	for _, tt := range []struct {
		config logic.Model
		want   []string // the packages that fail again
		whole  bool
	}{
		{config, []string{"broken", "cgo", "gen"}, true},
		{logic.Model{"linux", "amd64", "cgo", "gc", "amd64.v2"}, []string{"broken", "cgo", "gen"}, true},
		{logic.Model{"linux", "amd64", "cgo", "gc", "other"}, []string{"broken", "cgo", "gen"}, false},
		{logic.Model{"linux", "amd64", "cgo", "gc", "own"}, []string{"cgo"}, false},
		{logic.Model{"linux", "amd64", "cgo", "gc", "dep"}, []string{"cgo", "gen"}, false}, // broken can use dep.X
		{logic.Model{"linux", "arm64", "cgo", "gc"}, []string{"gen"}, false},
		{logic.Model{"linux", "amd64", "gc"}, []string{"gen"}, false},
	} {
		in := func(f logic.BDD) bool {
			for _, name := range table.Registry.Names() {
				v := table.Logic.Var(name)
				if !slices.Contains(tt.config, name) {
					v = table.Logic.Not(v)
				}
				f = table.Logic.And(f, v)
			}
			return table.Logic.Satisfiable(f)
		}
		var got []string
		for path, failed := range tr.Failed() {
			if in(failed) {
				got = append(got, strings.TrimPrefix(path, app+"/"))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%v: %v fail, want %v", tt.config, got, tt.want)
		}
		if got := in(whole.Failed()[app+"/dep"]); got != tt.whole {
			t.Errorf("%v: failure of the whole sample applies: %t, want %t", tt.config, got, tt.whole)
		}
	}
}

// TestCgoDeterminism has many C files that fail. The one that is reported must not vary.
func TestCgoDeterminism(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("no gcc")
	}
	files := map[string]string{"p/p.go": "package p\n\nimport \"C\"\n"}
	for _, name := range strings.Split("abcdefghijkl", "") {
		files["p/"+name+".c"] = "#include \"missing_" + name + ".h\"\n"
	}
	dir := writeModule(t, files)
	var first []model.LoadFailure
	for i := range 6 {
		l := load(t, dir, host(true), app+"/p")
		if i == 0 {
			first = l.Failures
			if len(first) != 1 || first[0].Kind != model.FailureCgo || !strings.Contains(first[0].Message, "missing_") {
				t.Fatalf("failures %v, want one for a missing header", first)
			}
		} else if !reflect.DeepEqual(l.Failures, first) {
			t.Fatalf("run %d: failures %v, before %v", i+1, l.Failures, first)
		}
	}
}

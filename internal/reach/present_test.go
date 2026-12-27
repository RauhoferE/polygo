package reach

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/model"
)

// load returns the table and closure of modules, given by the files in their
// directories. The first one is the main module.
func load(t *testing.T, mods []model.Module, files ...map[string]string) (*constraints.Table, *constraints.Closure) {
	t.Helper()
	for i, module := range files {
		mods[i].Dir = t.TempDir()
		for name, src := range module {
			p := filepath.Join(mods[i].Dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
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
	return table, constraints.NewImportGraph(table).Closure(mods[0].Path)
}

func result(module, pkg string, symbols ...string) model.Result {
	r := model.Result{Finding: model.Finding{Module: module}}
	for _, s := range symbols {
		r.Symbols = append(r.Symbols, model.VulnSymbol{GoID: "GO-1", Package: pkg, Symbol: s})
	}
	return r
}

func TestMarkNeverPresent(t *testing.T) {
	mods := []model.Module{
		{Path: "example.com/app", Main: true},
		{Path: "example.com/dep", Version: "v1.0.0"},
	}
	table, closure := load(t, mods, map[string]string{
		"main.go": "package main\nimport _ \"example.com/dep/used\"\n",
		"dead.go": "//go:build linux && windows\n\npackage main\nimport _ \"example.com/dep/unused\"\n",
	}, map[string]string{
		"used/a.go": `package used

type T struct{}
type G[P any] struct{}
type H[P, Q any] struct{}

func F()              { func() {}() }
func (T) Value()      {}
func (t *T) Pointer() {}
func (*G[P]) M()      {}
func (H[_, _]) M()    {}
func (*(T)) Paren()   {}
func Both()           {}
`,
		"used/b_windows.go": "package used\n\nfunc Windows() {}\nfunc init() {}\n",
		"used/c_nacl.go":    "package used\n\nfunc Dead() {}\nfunc (*T) Dead() {}\nfunc Everywhere() {}\n",
		"used/d.go":         "//go:build go1.99\n\npackage used\n\nfunc Dead() {}\nfunc Both() {}\n",
		"unused/a.go":       "package unused\n\nfunc F() {}\n",
	})

	const used = "example.com/dep/used"
	for _, tt := range []struct {
		pkg, symbol, reason string
		class               model.Class
	}{
		{used, "F", "", model.ClassUnknown},
		{used, "T.Value", "", model.ClassUnknown},
		{used, "T.Pointer", "", model.ClassUnknown},
		{used, "T.Paren", "", model.ClassUnknown},
		{used, "G.M", "", model.ClassUnknown},
		{used, "H.M", "", model.ClassUnknown},
		{used, "Windows", "", model.ClassUnknown},
		{used, "Both", "", model.ClassUnknown},
		{used, "init", "", model.ClassUnknown},
		{used, "init#1", "", model.ClassUnknown},
		{used, "Dead", OnlyDead, model.NeverPresent},
		{used, "T.Dead", OnlyDead, model.NeverPresent},
		{used, "Pointer", NotDeclared, model.ClassUnknown}, // only as a method
		{used, "T.F", NotDeclared, model.ClassUnknown},
		{used, "Renamed", NotDeclared, model.ClassUnknown},
		{"example.com/dep/unused", "F", NotImported, model.NeverPresent},
		{"example.com/dep/unused", "Renamed", NotImported, model.NeverPresent},
		{"example.com/dep", "F", NotImported, model.NeverPresent},
	} {
		results := []model.Result{result("example.com/dep", tt.pkg, tt.symbol)}
		if warnings := MarkNeverPresent(table, closure, mods, results); len(warnings) > 0 {
			t.Fatal(warnings)
		}
		s := results[0].Symbols[0]
		if s.Class != tt.class || s.Reason != tt.reason {
			t.Errorf("%s.%s: class %d, reason %q, want %d, %q", tt.pkg, tt.symbol, s.Class, s.Reason, tt.class, tt.reason)
		}
		if results[0].Class != tt.class {
			t.Errorf("%s.%s: the result has class %d, want %d", tt.pkg, tt.symbol, results[0].Class, tt.class)
		}
	}
}

func TestMarkNeverPresentResults(t *testing.T) {
	mods := []model.Module{{Path: "example.com/app", Main: true}, {Path: "example.com/dep", Version: "v1.0.0"}}
	table, closure := load(t, mods,
		map[string]string{"main.go": "package main\nimport _ \"example.com/dep\"\n"},
		map[string]string{"a.go": "package dep\n\nfunc F() {}\n", "b_zos.go": "package dep\n\nfunc Dead() {}\nfunc Dead2() {}\n"})
	noData := result("example.com/dep", "example.com/dep", "Dead")
	noData.Class = model.NoData
	results := []model.Result{
		result("example.com/dep", "example.com/dep", "Dead", "Dead2"),
		result("example.com/dep", "example.com/dep", "Dead", "F"),
		result("example.com/dep", "example.com/dep"),
		noData,
		result("example.com/notrequired", "example.com/notrequired", "F"),
	}
	MarkNeverPresent(table, closure, mods, results)
	var got []model.Class
	for _, r := range results {
		got = append(got, r.Class)
	}
	want := []model.Class{model.NeverPresent, model.ClassUnknown, model.ClassUnknown, model.NoData, model.NeverPresent}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("classes %v, want %v", got, want)
	}
	if got := results[3].Symbols[0].Class; got != model.NeverPresent {
		t.Errorf("the symbol of the result without data has class %d", got)
	}
}

// TestReplacedModule uses findings for the replacement, whose packages are imported by
// the path of the original.
func TestReplacedModule(t *testing.T) {
	mods := []model.Module{
		{Path: "example.com/app", Main: true},
		{Path: "example.com/orig", Version: "v1.0.0", Replace: &model.Module{Path: "example.com/fork", Version: "v1.1.0"}},
		{Path: "example.com/local", Version: "v1.0.0", Replace: &model.Module{Path: "../local"}},
	}
	table, closure := load(t, mods, map[string]string{
		"main.go": "package main\nimport (\n_ \"example.com/orig/p\"\n_ \"example.com/local/p\"\n)\n",
	}, map[string]string{
		"p/p.go": "package p\n\nfunc F() {}\n",
		"q/q.go": "package q\n\nfunc F() {}\n",
	}, map[string]string{
		"p/p.go": "package p\n\nfunc F() {}\n",
	})
	results := []model.Result{
		result("example.com/fork", "example.com/fork/p", "F"),
		result("example.com/fork", "example.com/fork/q", "F"),
		result("example.com/local", "example.com/local/p", "F"),
	}
	MarkNeverPresent(table, closure, mods, results)
	for i, want := range []model.Class{model.ClassUnknown, model.NeverPresent, model.ClassUnknown} {
		if got := results[i].Class; got != want {
			t.Errorf("%s: class %d, want %d", results[i].Symbols[0].Package, got, want)
		}
	}
}

func TestSyntaxError(t *testing.T) {
	mods := []model.Module{{Path: "example.com/app", Main: true}, {Path: "example.com/dep", Version: "v1.0.0"}}
	table, closure := load(t, mods,
		map[string]string{"main.go": "package main\nimport _ \"example.com/dep\"\n"},
		map[string]string{"bad.go": "package dep\n\nfunc F() {}\n\nfunc G( {\n"})
	results := []model.Result{result("example.com/dep", "example.com/dep", "F")}
	warnings := MarkNeverPresent(table, closure, mods, results)
	if len(warnings) != 1 || !strings.Contains(warnings[0].Error(), "bad.go") {
		t.Errorf("warnings %v, want one for bad.go", warnings)
	}
	if results[0].Class != model.ClassUnknown {
		t.Errorf("class %d, although F is declared", results[0].Class)
	}
}

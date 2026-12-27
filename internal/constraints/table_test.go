package constraints

import (
	"go/build/constraint"
	"reflect"
	"slices"
	"testing"

	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

func newTable(t *testing.T, files []File) *Table {
	t.Helper()
	table, err := NewTable(files)
	if err != nil {
		t.Fatal(err)
	}
	if len(table.Files) != len(files) {
		t.Fatalf("%d files in the table, want %d", len(table.Files), len(files))
	}
	return table
}

// formula builds a BDD from an expression in which every name is a variable. It does
// not use the tag rules of package logic, so these have to be written out.
func formula(t *testing.T, m *logic.Manager, expr string) logic.BDD {
	t.Helper()
	if expr == "" {
		return m.True()
	}
	x, err := constraint.Parse("//go:build " + expr)
	if err != nil {
		t.Fatal(err)
	}
	var build func(constraint.Expr) logic.BDD
	build = func(expr constraint.Expr) logic.BDD {
		switch x := expr.(type) {
		case *constraint.TagExpr:
			return m.Var(x.Tag)
		case *constraint.NotExpr:
			return m.Not(build(x.X))
		case *constraint.AndExpr:
			return m.And(build(x.X), build(x.Y))
		case *constraint.OrExpr:
			return m.Or(build(x.X), build(x.Y))
		}
		panic("unknown expression")
	}
	return build(x)
}

// checkPC compares the presence condition of the only file of a table.
func checkPC(t *testing.T, name string, files []File, want string) {
	t.Helper()
	if len(files) != 1 {
		t.Fatalf("%s: got %d files, want 1", name, len(files))
	}
	table := newTable(t, files)
	got := table.Files[0]
	if !table.Logic.Equivalent(got.PC, formula(t, table.Logic, want)) {
		t.Errorf("%s: the PC of constraint %v is not %q", name, got.Constraint(), want)
	}
	if (got.Status == Unconditional) != (want == "") {
		t.Errorf("%s: Status = %d, PC is %q", name, got.Status, want)
	}
}

// TestPresenceConditions covers all fixtures of the extraction.
func TestPresenceConditions(t *testing.T) {
	extractOne := func(file, src string) []File {
		return extract(t, model.Module{Path: "example.com/a", Dir: writeModule(t, map[string]string{file: src})})
	}
	for _, tt := range constraintFixtures {
		checkPC(t, tt.name, extractOne(tt.file, tt.src), tt.pc)
	}
	for _, tt := range positionFixtures {
		checkPC(t, tt.name, extractOne("a.go", tt.src), tt.want)
	}
	for _, tt := range suffixFixtures {
		want := map[string]string{"": "", "linux": "linux || android"}[tt.goos]
		switch {
		case want == "":
			want = tt.goarch
		case tt.goarch != "":
			want = "(" + want + ") && " + tt.goarch
		}
		var f File
		f.GOOS, f.GOARCH = suffixes(tt.base)
		checkPC(t, tt.base, []File{f}, want)
	}
}

// TestTagVariables checks which variables each kind of tag stands for.
func TestTagVariables(t *testing.T) {
	for _, tt := range []struct {
		line, want string
		kind       TagKind // of the first tag
	}{
		{"windows", "windows", GOOSTag},
		{"linux", "linux || android", GOOSTag},
		{"darwin", "darwin || ios", GOOSTag},
		{"solaris", "solaris || illumos", GOOSTag},
		{"nacl", "nacl", GOOSTag},
		{"unix", "aix || android || darwin || dragonfly || freebsd || hurd || illumos || ios || linux || netbsd || openbsd || solaris", GOOSTag},
		{"amd64", "amd64", GOARCHTag},
		{"sparc64", "sparc64", GOARCHTag},
		{"cgo", "cgo", CgoTag},
		{"gc", "gc", CompilerTag},
		{"gccgo", "gccgo", CompilerTag},
		{"go1.21", "go1.21", ReleaseTag},
		{"go1.21.3", "go1.21.3", UserTag}, // never set by Go
		{"go1", "go1", UserTag},
		{"amd64.v3", "amd64.v3", MicroarchTag},
		{"arm.7", "arm.7", MicroarchTag},
		{"arm64.v8.1", "arm64.v8.1", MicroarchTag},
		{"386.sse2", "386.sse2", MicroarchTag},
		{"foo.v1", "foo.v1", UserTag},
		{"goexperiment.jsonv2", "goexperiment.jsonv2", ExperimentTag},
		{"goexperiment.regabiargs", "goexperiment.regabiargs", ExperimentTag},
		{"goexperiment.unified", "goexperiment.unified", UserTag}, // no longer exists
		{"netgo", "netgo", UserTag},
		{"boringcrypto", "goexperiment.boringcrypto", ExperimentTag},
		// Always true, but not without a constraint.
		{"foo || !foo", "", UserTag},
		{"windows || !(windows && foo)", "", GOOSTag},
		{"unix || !linux", "", GOOSTag}, // unix includes linux and android
		// Always true in a valid configuration only, which is not decided here.
		{"go1.1", "go1.1", ReleaseTag},
		{"gc || gccgo", "gc || gccgo", CompilerTag},
		{"unix || !linux", "unix || !linux", GOOSTag},
	} {
		x, err := constraint.Parse("//go:build " + tt.line)
		if err != nil {
			t.Fatal(err)
		}
		if tt.line == "unix || !linux" { // true, as unix includes linux and android
			tt.want = ""
		}
		checkPC(t, tt.line, []File{{Line: x}}, tt.want)
		first := x
		for {
			if or, ok := first.(*constraint.OrExpr); ok {
				first = or.X
				continue
			}
			break
		}
		if got := KindOf(first.String()); got != tt.kind {
			t.Errorf("KindOf(%s) = %d, want %d", first, got, tt.kind)
		}
	}
}

func TestTable(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"a.go":       "package p\n",
		"b_linux.go": "//go:build foo && go1.21 && gc\n\npackage p\n",
		"c.go":       "//go:build amd64.v2 || bar || !foo\n\npackage p\n",
		"d.go":       "//go:build linux && gc && go1.21 && foo\n\npackage p\n",
	})
	files := extract(t, model.Module{Path: "example.com/a", Dir: dir})
	table := newTable(t, files)
	for i, f := range table.Files {
		if !reflect.DeepEqual(f.File, files[i]) {
			t.Errorf("file %d is %s, want %s", i, f.Path, files[i].Path)
		}
	}
	if got, want := table.UserTags(), []string{"bar", "foo"}; !slices.Equal(got, want) {
		t.Errorf("UserTags() = %v, want %v", got, want)
	}
	wantTags := append(toolchainTags(), "bar", "foo")
	slices.Sort(wantTags)
	if got := table.Registry.Tags(); !slices.Equal(got, wantTags) {
		t.Errorf("Registry.Tags() = %v, want %v", got, wantTags)
	}
	if table.Files[1].PC != table.Files[3].PC {
		t.Error("the same condition as a suffix and in the line has different PCs")
	}

	again := newTable(t, files)
	if !reflect.DeepEqual(again.Files, table.Files) || !slices.Equal(again.Registry.Names(), table.Registry.Names()) {
		t.Error("a second table is different")
	}

	if empty := newTable(t, nil); len(empty.UserTags()) != 0 {
		t.Errorf("UserTags() without files = %v", empty.UserTags())
	}
}

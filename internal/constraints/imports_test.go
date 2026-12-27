package constraints

import (
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/model"
)

func restricted(t *testing.T, files []File) *Table {
	t.Helper()
	table := newTable(t, files)
	table.Restrict(Toolchain(table.Logic, table.Registry, loadPorts(t)))
	return table
}

func TestStatus(t *testing.T) {
	tests := []struct {
		line string
		want Status
	}{
		{"linux && windows", Dead},
		{"go1.99", Dead},
		{"!go1.18", Dead},
		{"nacl", Dead},
		{"js && cgo", Dead},
		{"windows && unix", Dead},
		{"foo && !foo", Dead},
		{"go1.18", Unconditional},
		{"gc || gccgo", Unconditional},
		{"unix || windows || plan9 || js || wasip1", Unconditional},
		{"!nacl", Unconditional},
		{"foo || !foo", Unconditional},
		{"linux", Conditional},
		{"gc", Conditional},
		{"cgo", Conditional},
		{"ignore", Conditional}, // can be set with -tags
		{"go1.18 && linux", Conditional},
	}
	var lines []string
	for _, tt := range tests {
		lines = append(lines, tt.line)
	}
	files := append(filesWith(t, lines...), File{}) // and one without a constraint
	table := restricted(t, files)
	count := map[Status]int{Unconditional: 1}
	for i, tt := range tests {
		count[tt.want]++
		if got := table.Files[i].Status; got != tt.want {
			t.Errorf("%s: status %d, want %d", tt.line, got, tt.want)
		}
	}
	if got := table.Files[len(tests)].Status; got != Unconditional {
		t.Errorf("no constraint: status %d", got)
	}
	for _, status := range []Status{Conditional, Unconditional, Dead} {
		if got := len(table.With(status)); got != count[status] {
			t.Errorf("%d files with status %d, want %d", got, status, count[status])
		}
	}

	// Without Φ, only contradictions are dead.
	table = newTable(t, files)
	for i, tt := range tests {
		if got := table.Files[i].Status == Dead; got != (tt.line == "foo && !foo") {
			t.Errorf("%s without Φ: dead = %v", tt.line, got)
		}
	}
}

func TestHeaderImports(t *testing.T) {
	h, err := parseHeader([]byte("package p\n\nimport \"os\"\nimport (\n\t_ \"b.org/x\"\n\t. \"a.org/x\"\n\tn `c.org/x`\n\t\"C\"\n\to \"os\"\n)\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a.org/x", "b.org/x", "c.org/x", "os"}; h.name != "p" || !h.cgo || !slices.Equal(h.imports, want) {
		t.Errorf("got name %q, cgo %v, imports %v, want %v", h.name, h.cgo, h.imports, want)
	}
}

// closureFixture is an application and a dependency, replaced by a local directory.
func closureFixture(t *testing.T) (app string, mods []model.Module) {
	t.Helper()
	pkg := func(name string, imports ...string) string {
		src := "package " + name + "\n"
		for _, path := range imports {
			src += "import _ \"" + path + "\"\n"
		}
		return src
	}
	app = writeModule(t, map[string]string{
		"go.mod":              "module example.com/app\n\ngo 1.27\n\nrequire example.com/dep v1.0.0\n\nreplace example.com/dep => ./dep\n",
		"main.go":             pkg("main", "example.com/app/lib", "example.com/dep/always", "os"),
		"main_windows.go":     pkg("main", "example.com/dep/windows"),
		"dead.go":             "//go:build linux && windows\n\n" + pkg("main", "example.com/dep/dead"),
		"future.go":           "//go:build go1.99\n\n" + pkg("main", "example.com/dep/future"),
		"cmd/tool/tool.go":    pkg("main", "example.com/dep/tool"),
		"lib/lib.go":          pkg("lib"),
		"lib/lib_unix.go":     "//go:build unix\n\n" + pkg("lib", "example.com/dep/unix"),
		"unused/unused.go":    pkg("unused", "example.com/dep/unused"),
		"dep/go.mod":          "module example.com/dep\n\ngo 1.27\n",
		"dep/always/a.go":     pkg("always", "example.com/dep/indirect"),
		"dep/always/gen.go":   "//go:build ignore\n\n" + pkg("main", "example.com/dep/generator"),
		"dep/indirect/i.go":   pkg("indirect"),
		"dep/generator/g.go":  pkg("generator"),
		"dep/windows/w.go":    pkg("windows"),
		"dep/windows/u.go":    "//go:build unix\n\n" + pkg("windows", "example.com/dep/both"),
		"dep/both/b.go":       pkg("both"),
		"dep/dead/d.go":       pkg("dead", "example.com/dep/behinddead"),
		"dep/behinddead/b.go": pkg("behinddead"),
		"dep/future/f.go":     pkg("future"),
		"dep/tool/t.go":       pkg("tool"),
		"dep/unix/u.go":       pkg("unix"),
		"dep/unused/u.go":     pkg("unused"),
	})
	return app, []model.Module{
		{Path: "example.com/app", Dir: app, Main: true},
		{Path: "example.com/dep", Version: "v1.0.0", Dir: filepath.Join(app, "dep"), Replace: &model.Module{Path: "./dep"}},
	}
}

func TestClosure(t *testing.T) {
	_, mods := closureFixture(t)
	table := restricted(t, extract(t, mods...))
	graph := NewImportGraph(table)
	c := graph.Closure("example.com/app")
	want := []string{
		"example.com/app", "example.com/app/cmd/tool", "example.com/app/lib",
		"example.com/dep/always",
		"example.com/dep/both", // too much: imported on windows only, by a file for unix
		"example.com/dep/indirect", "example.com/dep/tool", "example.com/dep/unix", "example.com/dep/windows",
		"os",
	}
	if got := c.Packages(); !slices.Equal(got, want) {
		t.Errorf("closure:\n got %v\nwant %v", got, want)
	}
	for _, p := range want {
		if !c.Contains(p) {
			t.Errorf("Contains(%s) = false", p)
		}
	}
	for _, p := range []string{"dead", "behinddead", "future", "unused", "generator"} {
		if c.Contains("example.com/dep/" + p) {
			t.Errorf("Contains(example.com/dep/%s) = true", p)
		}
	}
	if want := []string{"example.com/app", "example.com/app/cmd/tool"}; !slices.Equal(c.Roots, want) || c.Library || len(c.Missing) > 0 {
		t.Errorf("roots %v, library %v, missing %v, want roots %v", c.Roots, c.Library, c.Missing, want)
	}

	// always/gen.go is a main package next to a library, and dep/both is unconditional.
	var conditional []string
	for _, f := range c.Files(table, Conditional) {
		conditional = append(conditional, f.Path)
	}
	if want := []string{"lib/lib_unix.go", "main_windows.go", "windows/u.go"}; !slices.Equal(conditional, want) {
		t.Errorf("conditional files %v, want %v", conditional, want)
	}

	// The guard of an import is the PC of the file.
	guard := graph.Imports[Package{Path: "example.com/app", Main: true}]["example.com/dep/windows"]
	if guard != table.Logic.Var("windows") {
		t.Error("the import in main_windows.go does not have the condition windows")
	}
}

func TestImportGuards(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"a_windows.go": "package p\nimport \"x.org/x\"\n",
		"b_plan9.go":   "package p\nimport \"x.org/x\"\n",
		"c.go":         "package p\nimport \"example.com/p/none\"\nimport \"fmt\"\n",
	})
	table := restricted(t, extract(t, model.Module{Path: "example.com/p", Dir: dir}))
	g, m := NewImportGraph(table), table.Logic
	imports := g.Imports[Package{Path: "example.com/p"}]
	if imports["x.org/x"] != m.Or(m.Vars("plan9", "windows")...) || imports["fmt"] != m.True() {
		t.Error("the guard is not the disjunction of the PCs")
	}

	// A module without main package, and imports without files.
	c := g.Closure("example.com/p")
	if want := []string{"example.com/p/none", "x.org/x"}; !c.Library || !slices.Equal(c.Missing, want) {
		t.Errorf("library %v, missing %v, want %v", c.Library, c.Missing, want)
	}
}

// TestClosureMatchesGoList checks that the closure has every package the go command
// needs to build the application, that no file it compiles is dead, and that it compiles
// all unconditional files.
func TestClosureMatchesGoList(t *testing.T) {
	app, mods := closureFixture(t)
	table := restricted(t, extract(t, mods...))
	checkBuilds(t, table, mods, NewImportGraph(table).Closure("example.com/app"), app, "./", "./cmd/...")
}

func checkBuilds(t *testing.T, table *Table, mods []model.Module, c *Closure, dir string, patterns ...string) {
	t.Helper()
	dirs := map[string]string{}
	for _, m := range mods {
		dirs[m.Path] = m.Dir
	}
	files := map[string]map[string]Status{} // directory → name → status
	for _, f := range table.Files {
		dir, name := filepath.Split(filepath.Join(dirs[f.Module], filepath.FromSlash(f.Path)))
		dir = filepath.Clean(dir)
		if files[dir] == nil {
			files[dir] = map[string]Status{}
		}
		files[dir][name] = f.Status
	}
	for _, p := range loadPorts(t) {
		for _, cgo := range []string{"0", "1"} {
			if cgo == "1" && !p.CgoSupported {
				continue
			}
			cfg := config{p.GOOS, p.GOARCH, cgo}
			t.Run(cfg.String(), func(t *testing.T) {
				t.Parallel()
				out := goCmd(t, cfg, dir, append([]string{"list", "-e", "-deps", "-json=ImportPath,Standard,Dir,GoFiles,CgoFiles"}, patterns...)...)
				count := 0
				for dec := json.NewDecoder(strings.NewReader(out)); ; {
					var p struct {
						ImportPath, Dir   string
						Standard          bool
						GoFiles, CgoFiles []string
					}
					if err := dec.Decode(&p); errors.Is(err, io.EOF) {
						break
					} else if err != nil {
						t.Fatal(err)
					}
					if p.Standard {
						continue
					}
					count++
					if !c.Contains(p.ImportPath) {
						t.Errorf("%s is not in the closure", p.ImportPath)
					}
					built := append(p.GoFiles, p.CgoFiles...)
					for _, name := range built {
						if status, ok := files[p.Dir][name]; !ok || status == Dead {
							t.Errorf("%s/%s is built, but dead or unknown", p.ImportPath, name)
						}
					}
					for name, status := range files[p.Dir] {
						if status == Unconditional && !slices.Contains(built, name) {
							t.Errorf("%s/%s is not built, but unconditional", p.ImportPath, name)
						}
					}
				}
				if count == 0 {
					t.Error("go list returned no packages")
				}
			})
		}
	}
}

// TestMixed has directories with several package names.
func TestMixed(t *testing.T) {
	file := func(pkg, name, src string) File {
		f := filesWith(t, "foo")[0]
		if src == "" {
			f.Line = nil
		} else {
			f.Line = filesWith(t, src)[0].Line
		}
		f.Module, f.Package, f.Path, f.Name = "m", pkg, pkg+"/"+name+".go", name
		return f
	}
	gen := file("m/lib", "main", "ignore")
	gen.Imports = []string{"example.com/tool"}
	files := []File{
		file("m/lib", "lib", ""), gen, file("m/lib", "other", "linux"),
		file("m/only", "only", "linux"), file("m/only", "main", "ignore"), // on windows it is alone
		file("m/either", "a", "foo"), file("m/either", "b", "!foo"),
		file("m/both", "a", ""), file("m/both", "b", ""), // cannot be built at all
		file("m/dead", "lib", ""), file("m/dead", "main", "linux && windows"),
		file("m/cond", "lib", "linux"), file("m/cond", "main", "linux && ignore"),
		file("m/types", "lib", ""), file("m/types", "main", "ignore"), file("m/types", "lib", "ignore && linux"),
		file("m/types2", "lib", "linux"), file("m/types2", "main", "ignore"), file("m/types2", "lib", "ignore && linux"),
		file("m/alone", "lib", ""), file("m/alone", "lib", "ignore"), // no generator
	}
	table := restricted(t, files)
	want := []Status{
		Unconditional, Mixed, Mixed,
		Conditional, Conditional,
		Conditional, Conditional,
		Unconditional, Unconditional,
		Unconditional, Dead,
		Conditional, Mixed,
		Unconditional, Mixed, Mixed,
		Conditional, Conditional, Mixed,
		Unconditional, Conditional,
	}
	for i, f := range table.Files {
		if f.Status != want[i] {
			t.Errorf("%s: status %d, want %d", f.Path, f.Status, want[i])
		}
	}

	// A generator is not a program of the module, and what it imports is not needed.
	table = restricted(t, files[:2])
	c := NewImportGraph(table).Closure("m")
	if !c.Library || !slices.Equal(c.Packages(), []string{"m/lib"}) || len(c.Files(table, Mixed)) > 0 {
		t.Errorf("library %t, packages %v, want only m/lib", c.Library, c.Packages())
	}
}

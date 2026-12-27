package sampling

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/build/constraint"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

// load writes a module with the package example.com/p and returns its directory and table.
// The files are given by their names, with a constraint or "".
func load(t *testing.T, files map[string]string) (dir string, table *constraints.Table) {
	t.Helper()
	dir = t.TempDir()
	write := func(name, src string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/p\n\ngo 1.27\n")
	for name, line := range files {
		src := "package p\n"
		if line != "" {
			src = "//go:build " + line + "\n\n" + src
		}
		write(name, src)
	}
	found, warnings, err := constraints.Extract([]model.Module{{Path: "example.com/p", Dir: dir, Main: true}})
	if err != nil || len(warnings) > 0 {
		t.Fatal(err, warnings)
	}
	table, err = constraints.NewTable(found)
	if err != nil {
		t.Fatal(err)
	}
	ports, err := constraints.LoadPorts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	table.Restrict(constraints.Toolchain(table.Logic, table.Registry, ports))
	return dir, table
}

func cover(t *testing.T, table *constraints.Table) Coverage {
	t.Helper()
	c, err := Cover(table, table.With(constraints.Conditional), true)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func names(files []constraints.Presence) []string {
	var names []string
	for _, f := range files {
		names = append(names, f.Path)
	}
	return names
}

func TestCover(t *testing.T) {
	for _, tt := range []struct {
		name  string
		files map[string]string
		want  [][]string // files of each sample
	}{
		{"exclusive", map[string]string{"a_linux.go": "", "a_windows.go": ""}, [][]string{{"a_linux.go"}, {"a_windows.go"}}},
		{"compatible", map[string]string{"a_linux.go": "", "b_amd64.go": "", "c.go": "foo", "d.go": "cgo", "e.go": "!bar", "f.go": "unix"},
			[][]string{{"a_linux.go", "b_amd64.go", "c.go", "d.go", "e.go", "f.go"}}},
		{"tag and negation", map[string]string{"a.go": "foo", "b.go": "!foo", "c_linux.go": ""},
			[][]string{{"a.go", "c_linux.go"}, {"b.go", "c_linux.go"}}},
		{"in several samples", map[string]string{"a_linux.go": "", "b_windows.go": "", "c.go": "linux || windows"},
			[][]string{{"a_linux.go", "c.go"}, {"b_windows.go", "c.go"}}},
		{"pairwise compatible only", map[string]string{"a.go": "a && !b", "b.go": "b && !c", "c.go": "c && !a"},
			[][]string{{"a.go"}, {"b.go"}, {"c.go"}}},
		{"only valid platforms", map[string]string{"a_darwin.go": "", "b_s390x.go": ""}, [][]string{{"a_darwin.go"}, {"b_s390x.go"}}},
		{"gccgo apart", map[string]string{"a.go": "gccgo || foo", "b.go": "gccgo", "c.go": "gc"},
			[][]string{{"a.go", "c.go"}, {"a.go", "b.go"}}},
		{"ignore first", map[string]string{"a.go": "ignore", "b_linux.go": "", "c.go": "foo"},
			[][]string{{"a.go", "b_linux.go", "c.go"}}}, // it is the first file and compatible
		{"ignore later", map[string]string{"a_linux.go": "", "b.go": "ignore", "c.go": "foo"},
			[][]string{{"a_linux.go", "c.go"}, {"a_linux.go", "b.go"}}}, // linux is the default
		{"no conditional files", map[string]string{"a.go": "", "b.go": "go1.18", "c.go": "linux && windows"}, [][]string{nil}},
	} {
		_, table := load(t, tt.files)
		c := cover(t, table)
		var got [][]string
		for _, s := range c.Samples {
			got = append(got, names(s.Files))
		}
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: samples have the files %v, want %v", tt.name, got, tt.want)
		}
		if n := len(table.With(constraints.Conditional)); c.Covered != n || len(c.Uncovered) > 0 {
			t.Errorf("%s: %d of %d files covered, uncovered: %v", tt.name, c.Covered, n, names(c.Uncovered))
		}
	}
}

// TestCoverDead passes a dead file, which cannot be covered.
func TestCoverDead(t *testing.T) {
	_, table := load(t, map[string]string{"a.go": "linux && windows", "b_linux.go": ""})
	c, err := Cover(table, table.Files, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Samples) != 1 || c.Covered != 1 || !slices.Equal(names(c.Uncovered), []string{"a.go"}) {
		t.Errorf("%d samples, %d covered, uncovered %v", len(c.Samples), c.Covered, names(c.Uncovered))
	}
}

// TestCoverWithoutGccgo has a file that needs gccgo, which is not installed.
func TestCoverWithoutGccgo(t *testing.T) {
	_, table := load(t, map[string]string{"a.go": "gccgo", "b.go": "gccgo || foo", "c_linux.go": ""})
	valid := table.Valid
	c, err := Cover(table, table.Files, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Samples) != 1 || c.Samples[0].Vector.Compiler != "gc" || !slices.Equal(names(c.Samples[0].Files), []string{"b.go", "c_linux.go"}) {
		t.Errorf("samples %v", c.Samples)
	}
	if !slices.Equal(names(c.Uncovered), []string{"a.go"}) || c.Uncovered[0].Status != constraints.Conditional || table.Valid != valid {
		t.Errorf("uncovered %v, want a.go, still conditional", c.Uncovered)
	}
}

// TestDefaults checks what is chosen if the files leave it open.
func TestDefaults(t *testing.T) {
	_, table := load(t, map[string]string{"a.go": "", "b.go": "foo || !bar"})
	c := cover(t, table)
	want := model.BuildVector{GOOS: "linux", GOARCH: "amd64", Compiler: "gc", Env: map[string]string{"GOAMD64": "v1"}}
	if len(c.Samples) != 1 || !reflect.DeepEqual(c.Samples[0].Vector, want) {
		t.Errorf("samples %v, want one with %v", c.Samples, want)
	}
}

// TestPlatformDefaults uses constraints that also match a related system.
func TestPlatformDefaults(t *testing.T) {
	for name, want := range map[string]string{"a_linux.go": "linux/amd64", "a_darwin.go": "darwin/amd64", "a_solaris.go": "solaris/amd64", "a_ios.go": "ios/amd64", "a_arm64.go": "linux/arm64"} {
		_, table := load(t, map[string]string{name: ""})
		v := cover(t, table).Samples[0].Vector
		if got := v.GOOS + "/" + v.GOARCH; got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// manyFiles has constraints of every kind, many of which exclude each other.
var manyFiles = map[string]string{
	"always.go": "", "dead.go": "js && cgo",
	"a_linux.go": "", "a_windows.go": "", "a_darwin.go": "", "a_android.go": "", "a_js.go": "", "a_plan9_arm.go": "",
	"b_unix.go": "unix", "b_other.go": "!unix", "b_solaris.go": "solaris && !illumos",
	"c_cgo.go": "cgo", "c_nocgo.go": "!cgo",
	"d_v1.go": "amd64 && !amd64.v2", "d_v3.go": "amd64.v3", "d_v4.go": "amd64.v4",
	"e_arm.go": "arm && !arm.6", "e_arm7.go": "arm.7", "e_v8.go": "arm64 && !arm64.v8.1", "e_v9.go": "arm64.v9.2 && !arm64.v9.3",
	"f_soft.go": "386.softfloat", "f_sse.go": "386.sse2", "f_hard.go": "mipsle.hardfloat", "f_mips64.go": "mips64.softfloat",
	"g_power.go": "ppc64le.power9 && !ppc64le.power10", "g_rva.go": "riscv64.rva22u64", "g_wasm.go": "wasm.signext",
	"h_gc.go": "gc", "h_gccgo.go": "gccgo",
	"i_tag.go": "foo", "i_notag.go": "!foo && bar", "i_ignore.go": "ignore", "i_race.go": "race",
	"j_json.go": "goexperiment.jsonv2", "j_nojson.go": "!goexperiment.jsonv2", "j_arenas.go": "goexperiment.arenas",
	"j_boring.go": "boringcrypto", "j_old.go": "goexperiment.unified", "j_regabi.go": "goexperiment.regabiargs", "j_noregabi.go": "!goexperiment.regabiargs",
}

// TestMatchesGoList gives the build vectors to the go command, which has to build exactly
// the files of the sample and the unconditional ones.
func TestMatchesGoList(t *testing.T) {
	dir, table := load(t, manyFiles)
	c := cover(t, table)
	if len(c.Uncovered) > 0 || c.Covered != len(manyFiles)-2 {
		t.Errorf("%d files covered, uncovered: %v", c.Covered, names(c.Uncovered))
	}
	for _, s := range c.Samples {
		want := append(names(s.Files), names(table.With(constraints.Unconditional))...)
		slices.Sort(want)
		got := goList(t, dir, s.Vector, ".")[dir]
		if !slices.Equal(got, want) {
			t.Errorf("%s\n go list has %v\nthe sample has %v", s.Vector, got, want)
		}
	}
}

// goList returns the files the go command would build, by directory and sorted.
func goList(t *testing.T, dir string, v model.BuildVector, patterns ...string) map[string][]string {
	t.Helper()
	args := slices.Concat([]string{"list", "-e", "-find", "-json=Dir,GoFiles,CgoFiles"}, v.Flags(), patterns)
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir = dir
	cmd.Env = slices.Concat(cmd.Environ(), []string{"GOFLAGS=", "GOWORK=off"}, v.Environ())
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("%s: %v: %s", v, err, exit.Stderr)
		}
		t.Fatal(err)
	}
	files := map[string][]string{}
	for dec := json.NewDecoder(strings.NewReader(string(out))); ; {
		var p struct {
			Dir               string
			GoFiles, CgoFiles []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return files
		} else if err != nil {
			t.Fatal(err)
		}
		files[p.Dir] = append(p.GoFiles, p.CgoFiles...)
		slices.Sort(files[p.Dir])
	}
}

// TestDeterminism loads the same files repeatedly.
func TestDeterminism(t *testing.T) {
	var first Coverage
	for i := range 5 {
		_, table := load(t, manyFiles)
		c := cover(t, table)
		if i == 0 {
			first = c
		} else if !reflect.DeepEqual(c, first) {
			t.Fatalf("run %d has other samples:\n%v\n%v", i+1, c.Samples, first.Samples)
		}
	}
}

func TestRetry(t *testing.T) {
	ports, err := constraints.LoadPorts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"a.go": "gccgo", "b.go": "linux && arm64", "c.go": "cgo", "d.go": "foo", "e.go": "bar && !foo", "f.go": "ignore",
		"g_windows.go": "", "h.go": "gccgo || baz", "i.go": "windows && !bar", "j.go": "", "k.go": "windows && linux",
	}
	for _, tt := range []struct {
		name  string
		files []string // not loaded, nil for all
		gccgo bool
		fails string   // where the package is known to fail
		want  []string // vector and files of each sample
	}{
		{"none", []string{}, false, "", nil},
		{"all", nil, false, "", []string{
			"linux/arm64 cgo=false gc []: b.go j.go",
			"linux/amd64 cgo=true gc []: c.go j.go",
			"linux/amd64 cgo=false gc [foo]: d.go j.go",
			"linux/amd64 cgo=false gc [bar]: e.go j.go",
			"windows/amd64 cgo=false gc []: g_windows.go i.go j.go",
			"linux/amd64 cgo=false gc [baz]: h.go j.go",
		}},
		{"needs gccgo or ignore", []string{"a.go", "f.go", "k.go"}, false, "", nil},
		{"with gccgo", []string{"a.go", "b.go", "f.go"}, true, "", []string{
			"linux/amd64 cgo=false gccgo []: a.go",
			"linux/arm64 cgo=false gc []: b.go",
		}},
		{"unconditional", []string{"j.go"}, false, "", []string{"linux/amd64 cgo=false gc []: j.go"}},
		// The preferences give way if the plainest configuration is known to fail.
		{"fails without tags", []string{"j.go"}, false, "!foo && !bar && !baz", []string{"linux/amd64 cgo=false gc [foo]: j.go"}},
		{"fails without cgo", []string{"j.go"}, false, "!cgo", []string{"linux/amd64 cgo=true gc []: j.go"}},
		{"fails on the platform", []string{"g_windows.go", "j.go"}, false, "linux && amd64 || windows && amd64", []string{
			"windows/arm64 cgo=false gc []: g_windows.go j.go",
		}},
		{"fails wherever it is built", []string{"b.go", "d.go"}, false, "linux && arm64", []string{"linux/amd64 cgo=false gc [foo]: d.go"}},
		{"fails everywhere", nil, false, "linux || !linux", nil},
	} {
		_, table := load(t, files)
		var open []constraints.Presence
		for _, f := range table.Files {
			if tt.files == nil || slices.Contains(tt.files, f.Path) {
				open = append(open, f)
			}
		}
		failed := map[string]logic.BDD{}
		if tt.fails != "" {
			expr, err := constraint.Parse("//go:build " + tt.fails)
			if err != nil {
				t.Fatal(err)
			}
			if failed["example.com/p"], err = table.Logic.Expr(expr); err != nil {
				t.Fatal(err)
			}
		}
		samples, err := Retry(table, open, failed, tt.gccgo)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range samples {
			v := s.Vector
			got = append(got, fmt.Sprintf("%s/%s cgo=%t %s %v: %s", v.GOOS, v.GOARCH, v.CGO, v.Compiler, v.Tags, strings.Join(names(s.Files), " ")))
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s:\n got %s\nwant %s", tt.name, strings.Join(got, "\n     "), strings.Join(tt.want, "\n     "))
		}

		// Every sample is valid, checked with the SAT solver instead of the BDD.
		for _, s := range samples {
			solver := logic.NewSolver(table.Registry)
			config := []logic.Lit{constraints.Toolchain(solver, table.Registry, ports)}
			for _, name := range table.Registry.Names() {
				v := solver.Var(name)
				if !slices.Contains(s.Config, name) {
					v = solver.Not(v)
				}
				config = append(config, v)
			}
			if !solver.Satisfiable(config...) {
				t.Errorf("%s: %s is not valid", tt.name, s.Vector)
			}
		}
		if again, err := Retry(table, open, failed, tt.gccgo); err != nil || !reflect.DeepEqual(again, samples) {
			t.Errorf("%s: other samples the second time: %v, error %v", tt.name, again, err)
		}
	}
}

package constraints

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

// config is a build configuration as set by environment variables.
type config struct{ goos, goarch, cgo string }

func (c config) String() string { return c.goos + "/" + c.goarch + " cgo=" + c.cgo }

func goCmd(t *testing.T, c config, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", args...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), "GOFLAGS=", "GOWORK=off", "GOOS="+c.goos, "GOARCH="+c.goarch, "CGO_ENABLED="+c.cgo)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	return string(out)
}

// goSrc returns the source directory of the standard library.
func goSrc(t *testing.T) string {
	t.Helper()
	root := strings.TrimSpace(goCmd(t, config{runtime.GOOS, runtime.GOARCH, "0"}, "", "env", "GOROOT"))
	dir, err := filepath.EvalSymlinks(filepath.Join(root, "src"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// tags returns the function that decides whether a tag is satisfied, following
// matchTag in go/build.
func (c config) tags(t *testing.T) func(string) bool {
	t.Helper()
	known := strings.Fields(goCmd(t, c, "", "list", "-f",
		`{{join context.ToolTags " "}} {{join context.ReleaseTags " "}} {{context.Compiler}}`, "unsafe"))
	known = append(known, c.goos, c.goarch)
	if c.cgo == "1" {
		known = append(known, "cgo")
	}
	switch c.goos {
	case "android":
		known = append(known, "linux")
	case "illumos":
		known = append(known, "solaris")
	case "ios":
		known = append(known, "darwin")
	}
	if !slices.Contains([]string{"windows", "plan9", "js", "wasip1"}, c.goos) {
		known = append(known, "unix")
	}
	if slices.Contains(known, "goexperiment.boringcrypto") {
		known = append(known, "boringcrypto")
	}
	return func(tag string) bool { return slices.Contains(known, tag) }
}

// formula returns the formula that only holds in this configuration.
func (c config) formula(table *Table, satisfied func(string) bool) logic.BDD {
	m := table.Logic
	this := m.True()
	for _, name := range table.Registry.Names() {
		on := satisfied(name)
		if KindOf(name) == GOOSTag { // where satisfied also accepts related systems
			on = name == c.goos
		}
		v := m.Var(name)
		if !on {
			v = m.Not(v)
		}
		this = m.And(this, v)
	}
	return this
}

// listFiles returns the files `go list` would build in the packages matching
// the patterns.
func listFiles(t *testing.T, c config, dir string, patterns ...string) []string {
	t.Helper()
	args := append([]string{"list", "-e", "-find", "-json=Dir,GoFiles,CgoFiles"}, patterns...)
	var names []string
	for dec := json.NewDecoder(strings.NewReader(goCmd(t, c, dir, args...))); ; {
		var p struct {
			Dir               string
			GoFiles, CgoFiles []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		for _, f := range append(p.GoFiles, p.CgoFiles...) {
			names = append(names, filepath.Join(p.Dir, f))
		}
	}
	slices.Sort(names)
	return names
}

// checkGoList compares the files whose constraints are satisfied with go list. The
// presence conditions have to give the same answers, and Φ_toolchain has to allow the
// configuration.
func checkGoList(t *testing.T, c config, dir string, files []File, want []string) {
	t.Helper()
	satisfied := c.tags(t)
	table := newTable(t, files)
	this := c.formula(table, satisfied)
	phi := Toolchain(table.Logic, table.Registry, loadPorts(t))
	if !table.Logic.Satisfiable(table.Logic.And(phi, this)) {
		t.Error("Φ_toolchain does not allow the configuration")
	}
	var got []string
	for _, f := range table.Files {
		expr := f.Constraint()
		built := expr == nil || expr.Eval(satisfied)
		if table.Logic.Satisfiable(table.Logic.And(f.PC, this)) != built {
			t.Errorf("%s: the constraint %v is %v, the PC is not", f.Path, expr, built)
		}
		if built {
			got = append(got, filepath.Join(dir, filepath.FromSlash(f.Path)))
		}
	}
	slices.Sort(got)
	if len(want) == 0 {
		t.Fatal("go list returned no files")
	}
	for _, f := range got {
		if _, ok := slices.BinarySearch(want, f); !ok {
			t.Errorf("%s is satisfied, but go list does not build it", f)
		}
	}
	for _, f := range want {
		if _, ok := slices.BinarySearch(got, f); !ok {
			t.Errorf("go list builds %s, but it is not satisfied", f)
		}
	}
}

// The standard library is a real module that makes heavy use of constraints and
// is available offline.
func TestMatchesGoList(t *testing.T) {
	dir := goSrc(t)
	files := extract(t, model.Module{Path: "std", Dir: dir})
	files = slices.DeleteFunc(files, func(f File) bool {
		return f.Package == "std/builtin" // for documentation only, ignored by go list
	})
	host := config{runtime.GOOS, runtime.GOARCH, "1"}
	for _, c := range []config{
		host,
		{runtime.GOOS, runtime.GOARCH, "0"},
		{"windows", "amd64", "0"},
		{"darwin", "arm64", "1"},
		{"android", "arm64", "1"},
		{"js", "wasm", "0"},
	} {
		t.Run(c.String(), func(t *testing.T) {
			t.Parallel()
			checkGoList(t, c, dir, files, listFiles(t, c, dir, "./..."))
		})
	}
}

// The copied tables must not get out of date when Go is updated.
func TestKnownPlatformsUpToDate(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(goSrc(t), "internal", "syslist", "syslist.go"))
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]map[string]bool{"KnownOS": knownOS, "KnownArch": knownArch} {
		_, table, ok := strings.Cut(string(src), "var "+name+" = map[string]bool{")
		if !ok {
			t.Fatalf("%s not found in syslist.go", name)
		}
		table, _, _ = strings.Cut(table, "\n}")
		want := 0
		for _, m := range regexp.MustCompile(`"(\w+)":\s+true`).FindAllStringSubmatch(table, -1) {
			want++
			if !got[m[1]] {
				t.Errorf("%s: %s is missing", name, m[1])
			}
		}
		if want != len(got) {
			t.Errorf("%s: got %d values, want %d", name, len(got), want)
		}
	}
}

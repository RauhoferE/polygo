package constraints

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/model"
)

// The fixtures are written by the tests instead of being in testdata, because
// gofmt would add //go:build lines to files that only have // +build lines.
func writeModule(t *testing.T, files map[string]string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func extract(t *testing.T, mods ...model.Module) []File {
	t.Helper()
	files, warnings, err := Extract(mods)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) > 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	return files
}

var constraintFixtures = []struct {
	name, file, src    string
	line, goos, goarch string
	cgo                bool
	all                string // the conjunction
	// The presence condition over variables, "" for true. Unlike the tag linux, the
	// variable linux does not include GOOS=android.
	pc string
}{
	{name: "no constraint", file: "a.go", src: "package a\n"},
	{
		name: "go:build", file: "a.go", src: "//go:build linux && !foo\n\npackage a\n",
		line: "linux && !foo", all: "linux && !foo", pc: "(linux && !foo) || (android && !foo)",
	},
	{
		name: "+build", file: "a.go", src: "// +build linux,!foo darwin\n// +build amd64\n\npackage a\n",
		line: "((linux && !foo) || darwin) && amd64", all: "((linux && !foo) || darwin) && amd64",
		pc: "amd64 && (darwin || ios || (!foo && (android || linux)))",
	},
	{
		name: "both, go:build wins", file: "a.go", src: "//go:build linux\n// +build windows\n\npackage a\n",
		line: "linux", all: "linux", pc: "android || linux",
	},
	{
		name: "both, reverse order", file: "a.go", src: "// +build windows\n\n//go:build linux\n\npackage a\n",
		line: "linux", all: "linux", pc: "android || linux",
	},
	{name: "GOOS suffix", file: "a_windows.go", src: "package a\n", goos: "windows", all: "windows", pc: "windows"},
	{name: "GOARCH suffix", file: "a_arm64.go", src: "package a\n", goarch: "arm64", all: "arm64", pc: "arm64"},
	{
		name: "GOOS_GOARCH suffix", file: "a_linux_amd64.go", src: "package a\n",
		goos: "linux", goarch: "amd64", all: "linux && amd64", pc: "!(!linux && !android) && amd64",
	},
	{name: `import "C"`, file: "a.go", src: "package a\n\n// int x;\nimport \"C\"\n", cgo: true, all: "cgo", pc: "cgo"},
	{
		name: `import "C" in a group`, file: "a.go", src: "package a\n\nimport \"fmt\"\nimport (\n\t\"os\"\n\t\"C\"\n)\n",
		cgo: true, all: "cgo", pc: "cgo",
	},
	{
		name: "all parts", file: "a_linux_amd64.go", src: "//go:build foo || bar\n\npackage a\n\nimport \"C\"\n",
		line: "foo || bar", goos: "linux", goarch: "amd64", cgo: true,
		all: "linux && amd64 && (foo || bar) && cgo",
		pc:  "cgo && amd64 && (linux || android) && !(!bar && !foo)",
	},
	{name: "ignore is an ordinary tag", file: "a.go", src: "//go:build ignore\n\npackage a\n", line: "ignore", all: "ignore", pc: "ignore"},
}

func TestExtractConstraints(t *testing.T) {
	for _, tt := range constraintFixtures {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeModule(t, map[string]string{tt.file: tt.src})
			files := extract(t, model.Module{Path: "example.com/a", Dir: dir})
			if len(files) != 1 {
				t.Fatalf("got %d files, want 1", len(files))
			}
			f := files[0]
			line := ""
			if f.Line != nil {
				line = f.Line.String()
			}
			if line != tt.line || f.GOOS != tt.goos || f.GOARCH != tt.goarch || f.Cgo != tt.cgo {
				t.Errorf("got line %q, GOOS %q, GOARCH %q, cgo %v", line, f.GOOS, f.GOARCH, f.Cgo)
			}
			all := ""
			if c := f.Constraint(); c != nil {
				all = c.String()
			}
			if all != tt.all {
				t.Errorf("got constraint %q, want %q", all, tt.all)
			}
		})
	}
}

func TestExtractWalk(t *testing.T) {
	const src = "package p\n"
	dir := writeModule(t, map[string]string{
		"go.mod":              "module example.com/orig\n",
		"root.go":             src,
		"root_test.go":        src,
		"_ignored.go":         src,
		".hidden.go":          src,
		"asm_amd64.s":         "",
		"sub/pkg/b.go":        src,
		"sub/pkg/a_linux.go":  src,
		"sub/doc.go":          "// Package documentation is ignored.\npackage documentation\n",
		"sub/testdata/t.go":   src,
		"sub/_x/x.go":         src,
		"sub/.git/x.go":       src,
		"vendor/v.org/v/v.go": src,
		"nested/go.mod":       "module example.com/nested\n",
		"nested/n.go":         src,
	})
	other := writeModule(t, map[string]string{"z.go": src})

	got := extract(t,
		model.Module{Path: "example.com/main", Dir: other, Main: true},
		model.Module{Path: "example.com/unneeded", Version: "v1.0.0"}, // not downloaded
		// Import paths use the original path of a replaced module.
		model.Module{Path: "example.com/orig", Version: "v1.0.0", Dir: dir,
			Replace: &model.Module{Path: "example.com/fork", Version: "v1.0.1", Dir: dir}},
	)
	want := []File{
		{Module: "example.com/main", Package: "example.com/main", Path: "z.go", Name: "p"},
		{Module: "example.com/orig", Package: "example.com/orig", Path: "root.go", Name: "p"},
		{Module: "example.com/orig", Package: "example.com/orig/sub/pkg", Path: "sub/pkg/a_linux.go", Name: "p", GOOS: "linux"},
		{Module: "example.com/orig", Package: "example.com/orig/sub/pkg", Path: "sub/pkg/b.go", Name: "p"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
}

func TestExtractWarnings(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"bad_expr.go":   "//go:build linux &&\n\npackage a\n",
		"bad_syntax.go": "packge a\n",
		"bad_twice.go":  "//go:build linux\n//go:build amd64\n\npackage a\n",
		"good.go":       "package a\n\nfunc f() { syntax errors after the imports do not matter\n",
	})
	files, warnings, err := Extract([]model.Module{{Path: "example.com/a", Dir: dir}})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "good.go" {
		t.Errorf("got files %+v, want good.go", files)
	}
	if len(warnings) != 3 {
		t.Fatalf("got warnings %v, want 3", warnings)
	}
	for i, name := range []string{"bad_expr.go", "bad_syntax.go", "bad_twice.go"} {
		if !strings.Contains(warnings[i].Error(), name) {
			t.Errorf("warning %q does not name %s", warnings[i], name)
		}
	}

	if _, _, err := Extract([]model.Module{{Path: "example.com/a", Dir: filepath.Join(dir, "none")}}); err == nil {
		t.Error("missing module directory: got no error")
	}
}

// The positions in which go/build accepts constraint lines.
var positionFixtures = []struct{ name, src, want string }{
	{"go:build after a license comment", "// License\n\n//go:build a\n\npackage p\n", "a"},
	{"go:build without blank line", "//go:build a\npackage p\n", "a"},
	{"go:build after a block comment", "/* License\n*/\n//go:build a\n\npackage p\n", "a"},
	{"go:build in a block comment", "/*\n//go:build a\n*/\n\npackage p\n", ""},
	{"go:build after the package clause", "package p\n\n//go:build a\n", ""},
	{"go:build with a space", "// go:build a\n\npackage p\n", ""},
	{"+build without blank line", "// +build a\npackage p\n", ""},
	{"+build in the doc comment", "// +build a\n\n// Package p.\n// +build b\npackage p\n", "a"},
	{"+build after a block comment", "/* License */\n\n// +build a\n\npackage p\n", ""},
	{"+build without space", "//+build a\n\npackage p\n", "a"},
	{"malformed +build term", "// +build a\n// +build b!\n\npackage p\n", "a && ignore"},
	{"Windows line ends", "//go:build a\r\n\r\npackage p\r\n", "a"},
	{"byte order mark", "\ufeff//go:build a\n\npackage p\n", "a"},
}

func TestLineConstraintPosition(t *testing.T) {
	for _, tt := range positionFixtures {
		h, err := parseHeader([]byte(tt.src))
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		got := ""
		if h.line != nil {
			got = h.line.String()
		}
		if got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

var suffixFixtures = []struct{ base, goos, goarch string }{
	{"a.go", "", ""},
	{"linux.go", "", ""}, // nothing before it
	{"amd64.go", "", ""},
	{"linux_amd64.go", "", "amd64"},
	{"_linux.go", "linux", ""},
	{"a_unix.go", "", ""},
	{"a_foo.go", "", ""},
	{"a_linux_foo.go", "", ""},
	{"a_foo_linux.go", "linux", ""},
	{"a_amd64_linux.go", "linux", ""}, // wrong order, only the last counts
	{"a_linux_arm64.go", "linux", "arm64"},
	{"a_linux.pb.go", "linux", ""}, // up to the first dot
	{"a.pb_linux.go", "", ""},
	{"a_linux_test.pb.go", "linux", ""},
	{"a_Linux.go", "", ""},
}

func TestSuffixes(t *testing.T) {
	for _, tt := range suffixFixtures {
		if goos, goarch := suffixes(tt.base); goos != tt.goos || goarch != tt.goarch {
			t.Errorf("suffixes(%q) = %q, %q, want %q, %q", tt.base, goos, goarch, tt.goos, tt.goarch)
		}
	}
}

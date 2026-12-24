package input

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/model"
)

// setupProxy serves the modules in testdata/proxy ("<path>@<version>"
// directories) from a file:// GOPROXY and points the go command at it and at an
// empty module cache, so the tests need no network. It returns the module cache.
func setupProxy(t *testing.T) string {
	t.Helper()
	src := filepath.Join("testdata", "proxy", "example.com")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	proxy, cache := t.TempDir(), t.TempDir()
	for _, e := range entries {
		name, version, ok := strings.Cut(e.Name(), "@")
		if !ok {
			t.Fatalf("unexpected fixture directory %s", e.Name())
		}
		dir := filepath.Join(src, e.Name())
		out := filepath.Join(proxy, "example.com", name, "@v")
		gomod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(out, version+".mod"), gomod)
		writeFile(t, filepath.Join(out, version+".info"), []byte(`{"Version":"`+version+`"}`))
		writeZip(t, filepath.Join(out, version+".zip"), dir, "example.com/"+e.Name())
	}
	t.Setenv("GOPROXY", "file://"+filepath.ToSlash(proxy))
	t.Setenv("GOMODCACHE", cache)
	t.Setenv("GOFLAGS", "-modcacherw") // lets t.TempDir delete the cache
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GONOPROXY", "none")
	return cache
}

func writeZip(t *testing.T, name, dir, prefix string) {
	t.Helper()
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		w, err := zw.Create(prefix + "/" + filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// copyApp copies the fixture app, so that tests can add files next to it.
func copyApp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "app"))); err != nil {
		t.Fatal(err)
	}
	return dir
}

// wantModules is the expected result for the fixture app in root.
func wantModules(root, cache string) []model.Module {
	cached := func(m string) string { return filepath.Join(cache, "example.com", m) }
	fork, local := cached("fork@v1.0.1"), filepath.Join(root, "local")
	return []model.Module{
		{Path: "example.com/app", Dir: root, Main: true},
		{Path: "example.com/direct", Version: "v1.2.0", Dir: cached("direct@v1.2.0")},
		{Path: "example.com/forked", Version: "v1.0.0", Dir: fork,
			Replace: &model.Module{Path: "example.com/fork", Version: "v1.0.1", Dir: fork}},
		{Path: "example.com/indirect", Version: "v1.1.0", Dir: cached("indirect@v1.1.0")},
		{Path: "example.com/local", Version: "v1.0.0", Dir: local,
			Replace: &model.Module{Path: "./local", Dir: local}},
		// Only in the graph through direct's go.mod, not needed by the app.
		{Path: "example.com/pruned", Version: "v1.0.0"},
	}
}

func checkModules(t *testing.T, got, want []model.Module) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d modules, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("module %d:\n got %+v (replace %+v)\nwant %+v (replace %+v)",
				i, got[i], got[i].Replace, want[i], want[i].Replace)
		}
	}
}

func TestLoadModules(t *testing.T) {
	cache := setupProxy(t)
	root := copyApp(t)

	// The first run starts with an empty module cache, the second with a full one.
	for range 2 {
		got, err := LoadModules(t.Context(), root)
		if err != nil {
			t.Fatal(err)
		}
		checkModules(t, got, wantModules(root, cache))
		for _, m := range got {
			if m.Dir == "" {
				continue
			}
			if _, err := os.Stat(filepath.Join(m.Dir, "go.mod")); err != nil {
				t.Errorf("%s: Dir has no source: %v", m.Path, err)
			}
		}
	}

	for _, name := range []string{"go.mod", "go.sum"} {
		before, err := os.ReadFile(filepath.Join("testdata", "app", name))
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != string(after) {
			t.Errorf("%s was modified", name)
		}
	}
}

// Neither a vendor directory nor an enclosing workspace may change the result.
func TestLoadModulesIgnoresVendorAndWorkspace(t *testing.T) {
	cache := setupProxy(t)
	parent := t.TempDir()
	root := filepath.Join(parent, "app")
	if err := os.CopyFS(root, os.DirFS(filepath.Join("testdata", "app"))); err != nil {
		t.Fatal(err)
	}
	if _, err := runGo(t.Context(), root, "mod", "vendor"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(parent, "go.work"), []byte("go 1.21\n\nuse (\n\t./app\n\t./other\n)\n"))
	writeFile(t, filepath.Join(parent, "other", "go.mod"), []byte("module example.com/other\n\ngo 1.21\n"))

	got, err := LoadModules(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	checkModules(t, got, wantModules(root, cache))
}

func TestLoadModulesInvalidRoot(t *testing.T) {
	// A directory inside a module is not a module root.
	sub := filepath.Join(copyApp(t), "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := LoadModules(t.Context(), sub)
	if !errors.Is(err, ErrNoGoMod) {
		t.Fatalf("got error %v, want ErrNoGoMod", err)
	}
	if !strings.Contains(err.Error(), sub) {
		t.Errorf("error %q does not name the path %s", err, sub)
	}

	if _, err := LoadModules(t.Context(), filepath.Join(sub, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing directory: got error %v, want os.ErrNotExist", err)
	}
	if _, err := LoadModules(t.Context(), filepath.Join(sub, "..", "go.mod")); err == nil {
		t.Error("path to a file: got no error")
	}
}

// A failing go command must surface its own message.
func TestLoadModulesReportsGoError(t *testing.T) {
	setupProxy(t)
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"),
		[]byte("module example.com/broken\n\ngo 1.21\n\nrequire example.com/nonexistent v1.0.0\n"))
	_, err := LoadModules(t.Context(), root)
	if err == nil || !strings.Contains(err.Error(), "example.com/nonexistent") {
		t.Errorf("got error %v, want one naming example.com/nonexistent", err)
	}
}

package input

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/RauhoferE/polygo/internal/model"
)

// ErrNoGoMod is returned (wrapped) if the given path is not a module root.
var ErrNoGoMod = errors.New("no go.mod found")

// LoadModules resolves the dependency graph of the Go module rooted at root,
// the directory containing go.mod. The main module comes first, the others are
// sorted by path and version.
//
// The result is the whole module graph after version selection, so it can
// contain modules that no package is imported from. Modules that are only in the
// graph because of a dependency's go.mod and that the main module does not need
// (graph pruning, go >= 1.17) are not downloaded and have an empty Dir.
//
// The analysed module's go.mod and go.sum are never modified.
func LoadModules(ctx context.Context, root string) ([]model.Module, error) {
	if root == "" {
		return nil, errors.New("no module directory given")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve module directory: %w", err)
	}
	// Check this ourselves: the go command would search the parent directories
	// and silently analyse an enclosing module.
	if err := checkModuleRoot(root); err != nil {
		return nil, err
	}

	mods, err := listModules(ctx, root)
	if err != nil {
		return nil, err
	}
	// Dir is only set for modules that are in the module cache.
	if slices.ContainsFunc(mods, func(m model.Module) bool { return m.Dir == "" }) {
		if _, err := runGo(ctx, root, "mod", "download"); err != nil {
			return nil, err
		}
		if mods, err = listModules(ctx, root); err != nil {
			return nil, err
		}
	}

	slices.SortFunc(mods, compareModules)
	return mods, nil
}

func checkModuleRoot(root string) error {
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("module directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory; expected the directory containing go.mod", root)
	}
	info, err = os.Stat(filepath.Join(root, "go.mod"))
	if errors.Is(err, fs.ErrNotExist) || (err == nil && info.IsDir()) {
		return fmt.Errorf("%w in %s; expected the root directory of a Go module", ErrNoGoMod, root)
	}
	return err
}

func compareModules(a, b model.Module) int {
	if a.Main != b.Main {
		if a.Main {
			return -1
		}
		return 1
	}
	return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Version, b.Version))
}

// listedModule is the part of the `go list -m -json` output we need.
type listedModule struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *listedModule
	Error   *struct{ Err string }
}

func (l listedModule) toModel() model.Module {
	m := model.Module{Path: l.Path, Version: l.Version, Dir: l.Dir, Main: l.Main}
	if l.Replace != nil {
		r := l.Replace.toModel()
		m.Replace = &r
	}
	return m
}

func listModules(ctx context.Context, root string) ([]model.Module, error) {
	// -mod=readonly: "all" cannot be computed from a vendor directory, which
	// would otherwise be used by default if there is one.
	out, err := runGo(ctx, root, "list", "-mod=readonly", "-m", "-json", "all")
	if err != nil {
		return nil, err
	}
	var mods []model.Module
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var l listedModule
		if err := dec.Decode(&l); err == io.EOF {
			return mods, nil
		} else if err != nil {
			return nil, fmt.Errorf("parse go list output: %w", err)
		}
		if l.Error != nil {
			return nil, fmt.Errorf("resolve module %s: %s", l.Path, l.Error.Err)
		}
		mods = append(mods, l.toModel())
	}
}

// runGo runs the go command in dir and returns its standard output.
func runGo(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = dir
	// An enclosing go.work would add its other modules and change versions.
	cmd.Env = append(cmd.Environ(), "GOWORK=off")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go %s in %s: %w\n%s",
			strings.Join(args, " "), dir, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

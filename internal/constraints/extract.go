package constraints

import (
	"fmt"
	"go/build/constraint"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/RauhoferE/polygo/internal/model"
)

// File is a Go source file with the separate parts of its build constraint. The
// file is built if all of them are satisfied.
type File struct {
	Module  string // module path as used in import paths, i.e. before replacement
	Package string // import path
	Path    string // relative to the module root, with slashes
	Name    string // package name in the package clause

	Imports []string // import paths without "C", sorted

	Line   constraint.Expr // //go:build line or // +build lines, nil if none
	GOOS   string          // filename suffix, empty if none
	GOARCH string          // filename suffix, empty if none
	Cgo    bool            // imports "C", so it needs cgo
}

// Constraint returns the conjunction of all parts, nil if there are none. As in
// //go:build lines, the tags of filename suffixes also match related systems,
// e.g. linux matches GOOS=android.
func (f File) Constraint() constraint.Expr {
	var expr constraint.Expr
	for _, tag := range []string{f.GOOS, f.GOARCH} {
		if tag != "" {
			expr = and(expr, &constraint.TagExpr{Tag: tag})
		}
	}
	expr = and(expr, f.Line)
	if f.Cgo {
		expr = and(expr, &constraint.TagExpr{Tag: "cgo"})
	}
	return expr
}

// Extract returns the non-test Go files of the modules and their constraints,
// in the order of mods and sorted by directory and name. Modules without Dir are
// skipped; they are not needed to build the main module.
//
// Like the go command, it ignores testdata and vendor directories, files and
// directories starting with "_" or ".", nested modules and files in package
// documentation.
//
// Files the go command could not build either, because their header is invalid,
// are left out and reported in warnings.
func Extract(mods []model.Module) (files []File, warnings []error, err error) {
	for _, m := range mods {
		if m.Dir == "" {
			continue
		}
		found, ws, err := extractModule(m)
		if err != nil {
			return nil, nil, fmt.Errorf("read module %s: %w", m.Path, err)
		}
		files = append(files, found...)
		warnings = append(warnings, ws...)
	}
	return files, warnings, nil
}

func extractModule(m model.Module) (files []File, warnings []error, err error) {
	// The separator makes WalkDir follow m.Dir if it is a symlink.
	root := filepath.Clean(m.Dir) + string(filepath.Separator)
	err = filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name != root && skipDir(name) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isSource(name, d) {
			return nil
		}
		src, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		h, err := parseHeader(src)
		if err != nil {
			warnings = append(warnings, fmt.Errorf("%s: %w", name, err))
			return nil
		}
		if h.documentation {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		f := File{
			Module:  m.Path,
			Package: path.Join(m.Path, path.Dir(rel)),
			Path:    rel,
			Name:    h.name,
			Imports: h.imports,
			Line:    h.line,
			Cgo:     h.cgo,
		}
		f.GOOS, f.GOARCH = suffixes(d.Name())
		files = append(files, f)
		return nil
	})
	return files, warnings, err
}

func skipDir(dir string) bool {
	base := filepath.Base(dir)
	if base == "testdata" || base == "vendor" || hidden(base) {
		return true
	}
	info, err := os.Stat(filepath.Join(dir, "go.mod")) // nested module
	return err == nil && !info.IsDir()
}

func isSource(name string, d fs.DirEntry) bool {
	base := d.Name()
	if !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go") || hidden(base) {
		return false
	}
	if d.Type()&fs.ModeSymlink != 0 {
		info, err := os.Stat(name)
		return err == nil && info.Mode().IsRegular()
	}
	return d.Type().IsRegular()
}

func hidden(base string) bool {
	return strings.HasPrefix(base, "_") || strings.HasPrefix(base, ".")
}

// suffixes returns the GOOS and GOARCH implied by a file name of the form
// *_GOOS.go, *_GOARCH.go or *_GOOS_GOARCH.go. There has to be something before
// the first underscore, so linux.go has no constraint.
func suffixes(base string) (goos, goarch string) {
	base, _, _ = strings.Cut(base, ".") // the first dot, as in go/build
	parts := strings.Split(base, "_")[1:]
	n := len(parts)
	if n > 0 && parts[n-1] == "test" { // e.g. x_linux_test.pb.go
		n--
	}
	if n == 0 {
		return "", ""
	}
	last := parts[n-1]
	switch {
	case knownOS[last]:
		return last, ""
	case !knownArch[last]:
		return "", ""
	case n >= 2 && knownOS[parts[n-2]]:
		return parts[n-2], last
	}
	return "", last
}

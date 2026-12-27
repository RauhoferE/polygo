package constraints

import (
	"maps"
	"slices"
	"strings"

	"github.com/RauhoferE/polygo/internal/logic"
)

// Package is a node of the import graph. The files of package main in a directory are
// a node of their own: other packages cannot import them, and often they are only
// tools next to a library, with the constraint ignore.
type Package struct {
	Path string
	Main bool
}

func (f File) node() Package { return Package{Path: f.Package, Main: f.Name == "main"} }

// ImportGraph is the variational import graph: every import has the condition under
// which it exists.
type ImportGraph struct {
	table   *Table
	module  map[Package]string               // module path
	Imports map[Package]map[string]logic.BDD // imported path → disjunction of the PCs of the files that import it
}

// NewImportGraph returns the import graph of all files in t.
func NewImportGraph(t *Table) *ImportGraph {
	g := &ImportGraph{table: t, module: map[Package]string{}, Imports: map[Package]map[string]logic.BDD{}}
	for _, f := range t.Files {
		if f.Status == Mixed {
			continue
		}
		p := f.node()
		g.module[p] = f.Module
		imports := g.Imports[p]
		if imports == nil {
			imports = map[string]logic.BDD{}
			g.Imports[p] = imports
		}
		for _, path := range f.Imports {
			imports[path] = t.Logic.Or(imports[path], f.PC) // the zero value is False
		}
	}
	return g
}

// Closure is the set of packages that the application can consist of.
type Closure struct {
	Roots    []string // where the search started, sorted
	Library  bool     // the module has no main package, so that all its packages are roots
	packages map[string]bool
	nodes    map[Package]bool

	// Missing are the packages that are imported but have no files, except for the
	// standard library. Builds that need them fail, unless the package is in a
	// directory that Extract ignores.
	Missing []string
}

// Contains reports whether the package is in the closure.
func (c *Closure) Contains(path string) bool { return c.packages[path] }

// Files returns the files of the closure with this status, in order. In a directory with
// a package and a main package, only the files of the one that is needed count.
func (c *Closure) Files(t *Table, status Status) []Presence {
	return slices.DeleteFunc(t.With(status), func(f Presence) bool { return !c.nodes[f.node()] })
}

// Packages returns all packages of the closure, sorted. This includes the standard
// library as far as it is imported directly.
func (c *Closure) Packages() []string { return slices.Sorted(maps.Keys(c.packages)) }

// Closure returns the import closure of the main packages of a module.
//
// It follows every import that exists in some valid configuration. The imports on a
// path to a package can still exclude each other, so the closure can be too large, but
// it contains every package of every valid build.
// Find every package that can end up in the application. It starts at the main package and follows the imports until it finds nothing new.
func (g *ImportGraph) Closure(module string) *Closure {
	c := &Closure{packages: map[string]bool{}, nodes: map[Package]bool{}}
	var todo []Package
	// The first round looks for package main files in your module that aren’t dead or mixed. If it finds any, the loop stops.
	// Otherwise the module is a library, so the second round takes all its other packages and sets Library to true.
	for _, main := range []bool{true, false} {
		for _, f := range g.table.Files {
			if p := f.node(); f.Module == module && p.Main == main && f.Status != Dead && f.Status != Mixed {
				todo = append(todo, p)
			}
		}
		if len(todo) > 0 {
			c.Library = !main
			break
		}
	}

	for _, p := range todo {
		c.Roots = append(c.Roots, p.Path)
	}
	slices.Sort(c.Roots)
	c.Roots = slices.Compact(c.Roots)
	for len(todo) > 0 {
		p := todo[len(todo)-1] // take package from the list
		todo = todo[:len(todo)-1]
		if c.nodes[p] { // has already checked the package
			continue
		}
		c.nodes[p] = true
		c.packages[p.Path] = true // Package belongs to the closure
		if _, ok := g.module[p]; !ok && !g.isStd(p.Path) {
			c.Missing = append(c.Missing, p.Path)
		}
		for path, condition := range g.Imports[p] {
			if g.table.possible(condition) {
				todo = append(todo, Package{Path: path})
			}
		}
	}
	slices.Sort(c.Missing)
	return c
}

// isStd reports whether a package without files is from the standard library. Like in
// the go command, that is the case if there is no dot in the first element. Modules can
// have such a path, too, if nobody downloads them.
func (g *ImportGraph) isStd(path string) bool {
	first, _, _ := strings.Cut(path, "/")
	if strings.Contains(first, ".") {
		return false
	}
	for _, module := range g.module {
		if path == module || strings.HasPrefix(path, module+"/") {
			return false
		}
	}
	return true
}

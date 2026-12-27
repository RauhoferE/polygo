package reach

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"

	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/model"
)

// The reasons for the class of a symbol, or for not having one.
const (
	NotImported = "package is not imported"
	OnlyDead    = "declared only in dead files"
	NotDeclared = "not declared in this version of the package"
)

// MarkNeverPresent finds the vulnerable symbols that are in no valid build and gives
// them the class NeverPresent: those whose package is not in the closure, and those
// that are declared only in dead files. A result gets the class if it has none yet and
// all its symbols have it.
//
// A symbol whose package is in the closure but does not declare it stays undecided, with
// Reason NotDeclared: vulndb has one list of symbols for all versions, and the vulnerable
// code may have had another name in this one.
//
// The warnings are syntax errors in the files of vulnerable packages.
func MarkNeverPresent(t *constraints.Table, c *constraints.Closure, mods []model.Module, results []model.Result) (warnings []error) {
	l := newLocator(t, mods)
	for i := range results {
		r := &results[i]
		all := len(r.Symbols) > 0
		for j := range r.Symbols {
			s := &r.Symbols[j]
			var absent bool
			if absent, s.Reason = l.absent(c, r.Finding.Module, *s); absent {
				s.Class = model.NeverPresent
			} else {
				all = false
			}
		}
		if all && r.Class == model.ClassUnknown {
			r.Class = model.NeverPresent
		}
	}
	return l.warnings
}

// locator finds declarations. It parses a package only when asked for it.
type locator struct {
	mods     []model.Module
	dirs     map[string]string                 // module path → source directory
	files    map[string][]constraints.Presence // package path → files
	parsed   map[string]map[string][]constraints.Presence
	warnings []error
}

func newLocator(t *constraints.Table, mods []model.Module) *locator {
	l := &locator{
		mods:   mods,
		dirs:   map[string]string{},
		files:  map[string][]constraints.Presence{},
		parsed: map[string]map[string][]constraints.Presence{},
	}
	for _, m := range mods {
		l.dirs[m.Path] = m.Dir
	}
	for _, f := range t.Files {
		if f.Status != constraints.Mixed { // in no build that succeeds
			l.files[f.Package] = append(l.files[f.Package], f)
		}
	}
	return l
}

// absent reports whether a symbol is in no valid build. module is the one vulndb and the
// scanner mean.
func (l *locator) absent(c *constraints.Closure, module string, s model.VulnSymbol) (absent bool, reason string) {
	reason = NotImported
	for _, path := range l.importPaths(module, s.Package) {
		if !c.Contains(path) {
			continue
		}
		declared := l.declarations(path)[symbolName(s.Symbol)]
		if len(declared) == 0 {
			return false, NotDeclared
		}
		for _, f := range declared {
			if f.Status != constraints.Dead {
				return false, ""
			}
		}
		reason = OnlyDead
	}
	return true, reason
}

// importPaths returns the paths by which a package of a module is imported. They are
// different if the module is a replacement: then the path of the replaced module is
// used.
func (l *locator) importPaths(module, pkg string) []string {
	rest, ok := strings.CutPrefix(pkg, module)
	if !ok {
		return []string{pkg}
	}
	var paths []string
	for _, m := range l.mods {
		if m.Path == module || m.Effective().Path == module {
			paths = append(paths, m.Path+rest)
		}
	}
	return paths
}

// symbolName maps the functions init#1, init#2 etc. to one name: how they are numbered
// depends on the configuration.
func symbolName(symbol string) string {
	if strings.HasPrefix(symbol, "init#") {
		return "init#"
	}
	return symbol
}

// declarations returns the files of a package that declare each function and method, by
// the names vulndb uses: "Func" and "Type.Method".
func (l *locator) declarations(pkg string) map[string][]constraints.Presence {
	if decls, ok := l.parsed[pkg]; ok {
		return decls
	}
	decls := map[string][]constraints.Presence{}
	l.parsed[pkg] = decls
	for _, f := range l.files[pkg] {
		// init is the initialization of the whole package, also of its variables.
		decls["init"] = append(decls["init"], f)

		name := filepath.Join(l.dirs[f.Module], filepath.FromSlash(f.Path))
		// Parses file and creates ast
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			l.warnings = append(l.warnings, err)
		}
		if file == nil {
			continue
		}
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok {
				if name := declaredName(fn); name != "init" {
					decls[name] = append(decls[name], f)
				} else {
					decls["init#"] = append(decls["init#"], f)
				}
			}
		}
	}
	return decls
}

// Takes function decleration from source code and returns it in the same way it is writen in vulndb
// func Parse() -> Parse
// func (s Server) Close() -> Server.Close
func declaredName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	t := fn.Recv.List[0].Type
	for {
		switch x := t.(type) {
		case *ast.ParenExpr:
			t = x.X
		case *ast.StarExpr:
			t = x.X
		case *ast.IndexExpr: // T[P]
			t = x.X
		case *ast.IndexListExpr: // T[P, Q]
			t = x.X
		case *ast.Ident:
			return x.Name + "." + fn.Name.Name
		default: // a syntax error
			return "." + fn.Name.Name
		}
	}
}

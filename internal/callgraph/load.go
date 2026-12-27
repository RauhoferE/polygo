package callgraph

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/RauhoferE/polygo/internal/model"
)

const loadMode = packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles |
	packages.NeedImports | packages.NeedDeps | packages.NeedModule |
	packages.NeedEmbedFiles | // reports missing ones, too
	packages.NeedTypes | packages.NeedTypesSizes | packages.NeedTypesInfo | packages.NeedSyntax

// Loaded are the packages of one configuration.
type Loaded struct {
	// Packages can be analysed. They come with syntax and types, include the
	// dependencies and the standard library, and are sorted by path. Do not use IllTyped
	// to filter them: it is also set if only a dependency failed.
	Packages []*packages.Package
	// Failed cannot be analysed, but the types of what they declare are known as far as
	// possible. Others may import them. Sorted by path.
	Failed   []*packages.Package
	Failures []model.LoadFailure // for each of Failed
	// Cycle says that all packages count as failed because of an import cycle. It can be
	// in the standard library, caused by any of the tags.
	Cycle bool
}

// ErrNoGccgo is returned for configurations that need gccgo if it is not installed.
var ErrNoGccgo = errors.New("gccgo is not installed")

// HasGccgo reports whether the go command can find gccgo.
func HasGccgo() bool {
	_, err := exec.LookPath(cmp.Or(os.Getenv("GCCGO"), "gccgo"))
	return err == nil
}

// Load loads the packages with these import paths and all their dependencies in a
// configuration. dir is the root of the main module.
//
// Packages that fail are left out, but the others are kept, even those that import them.
// An error is returned only if nothing could be loaded, for example ErrNoGccgo.
func Load(ctx context.Context, dir string, v model.BuildVector, paths []string) (*Loaded, error) {
	loaded := &Loaded{}
	if len(paths) == 0 {
		return loaded, nil // no pattern would mean the package in dir
	}
	if v.Compiler == "gccgo" && !HasGccgo() {
		return nil, ErrNoGccgo // the go command needs it even for packages without cgo
	}
	cfg := &packages.Config{
		Context: ctx,
		Mode:    loadMode,
		Dir:     dir,
		Env: slices.Concat(os.Environ(),
			[]string{"GOWORK=off", "GOTOOLCHAIN=local", "GOPACKAGESDRIVER=off"}, v.Environ()),
		// All given, so that GOFLAGS cannot change them. Like LoadModules, this ignores
		// a vendor directory. With -p=1, C files are compiled one after the other. Otherwise,
		// if several fail, it is random which one is reported.
		BuildFlags: []string{"-p=1", "-mod=readonly", "-compiler=" + v.Compiler, "-tags=" + strings.Join(v.Tags, ",")},
	}
	roots, err := packages.Load(cfg, paths...)
	if err != nil {
		return nil, fmt.Errorf("load packages for %s: %w", v, err)
	}
	var all []*packages.Package // dependencies first
	packages.Visit(roots, nil, func(p *packages.Package) {
		if p.PkgPath != "unsafe" { // has no syntax
			all = append(all, p)
		}
	})
	c := classifier{failures: map[string]*model.LoadFailure{}, tainted: map[string]*model.LoadFailure{}}
	cycle := hasImportCycle(all)
	loaded.Cycle = cycle
	for _, p := range all {
		if cycle {
			c.failures[p.PkgPath] = cycleFailure(p)
		}
		if cycle || c.add(p) != nil {
			loaded.Failed = append(loaded.Failed, p)
		} else {
			loaded.Packages = append(loaded.Packages, p)
		}
	}
	byPath := func(a, b *packages.Package) int { return strings.Compare(a.PkgPath, b.PkgPath) }
	slices.SortFunc(loaded.Packages, byPath)
	slices.SortFunc(loaded.Failed, byPath)
	for _, p := range loaded.Failed {
		loaded.Failures = append(loaded.Failures, *c.failures[p.PkgPath])
	}
	return loaded, nil
}

// hasImportCycle reports whether packages import each other. go/packages then leaves out
// one of the imports, but not always the same, and with it the packages that fail differ.
// As such a configuration cannot be built, all its packages count as failed.
func hasImportCycle(all []*packages.Package) bool {
	return slices.ContainsFunc(all, func(p *packages.Package) bool {
		return slices.ContainsFunc(p.Errors, func(e packages.Error) bool { return strings.Contains(e.Msg, "import cycle") })
	})
}

// cycleFailure returns the reason for a package of a configuration with an import cycle:
// what the go command says about the package itself, or else the cycle.
func cycleFailure(p *packages.Package) *model.LoadFailure {
	f := &model.LoadFailure{Package: p.PkgPath, Kind: model.FailureOther, Message: "import cycle in this configuration"}
	for _, e := range p.Errors {
		if e.Kind == packages.ListError && !strings.HasPrefix(e.Msg, "# ") && !strings.Contains(e.Msg, "import cycle") {
			f.Message = firstLine(e.Msg)
			break
		}
	}
	return f
}

// classifier finds the cause of failures. The packages have to be classified after their
// dependencies.
type classifier struct {
	failures map[string]*model.LoadFailure // by path
	// tainted has a failure among all dependencies of a package, or its own.
	tainted map[string]*model.LoadFailure
}

var (
	// The name is not declared in the package.
	ownUndefined = regexp.MustCompile(`^undefined: (\w+)$`)
	// The field or method is not.
	memberUndefined = regexp.MustCompile(`^\S+ undefined \(type .* has no field or method (\w+)`)
	missingEmbed    = regexp.MustCompile(`^pattern .*: no matching files found`)

	// Errors about something in another package, given by its name or path.
	otherByName = regexp.MustCompile(`^undefined: (\w+)\.|^\S+ undefined \(type \*?(\w+)\.`)
	otherByPath = regexp.MustCompile(`^could not import (\S+) \(`)
)

// add returns why a package cannot be analysed, or nil if it can.
func (c classifier) add(p *packages.Package) *model.LoadFailure {
	f := c.classify(p)
	if f != nil {
		c.failures[p.PkgPath] = f
		c.tainted[p.PkgPath] = f
	} else if dep := c.brokenImport(p); dep != nil {
		c.tainted[p.PkgPath] = dep
	}
	return f
}

func (c classifier) classify(p *packages.Package) *model.LoadFailure {
	fail := func(kind model.FailureKind, message string) *model.LoadFailure {
		return &model.LoadFailure{Package: p.PkgPath, Kind: kind, Message: message}
	}
	inherit := func(dep *model.LoadFailure) *model.LoadFailure {
		return &model.LoadFailure{Package: p.PkgPath, Kind: dep.Kind, Message: dep.Message, Cause: cmp.Or(dep.Cause, dep.Package)}
	}
	if len(p.Errors) == 0 {
		if dep := c.brokenImport(p); dep != nil && hasInvalidTypes(p) {
			return inherit(dep)
		}
		return nil
	}

	// If cgo ran, the files that import "C" were replaced by generated ones.
	noCgo := importsC(p)
	for _, e := range p.Errors {
		// This is how the go command reports the output of cgo and the C compiler.
		if noCgo && e.Kind == packages.ListError && (strings.HasPrefix(e.Msg, "# ") || strings.Contains(e.Msg, "#cgo ")) {
			return fail(model.FailureCgo, firstLine(e.Msg))
		}
	}
	// Its other errors explain those of the type checker.
	for _, e := range p.Errors {
		if e.Kind == packages.ListError && !missingEmbed.MatchString(e.Msg) {
			return fail(model.FailureOther, firstLine(e.Msg))
		}
	}
	if m := missingGenerated(p); m != "" {
		return fail(model.FailureGenerate, m)
	}
	for _, e := range p.Errors {
		if dep := c.blamed(p, e.Msg); dep != nil {
			return inherit(dep)
		}
	}
	if noCgo {
		// The go command reports a missing C compiler only for runtime/cgo.
		if rt := c.failures["runtime/cgo"]; rt != nil {
			return inherit(rt)
		}
		if dep := c.brokenImport(p); dep != nil {
			return inherit(dep)
		}
		return fail(model.FailureCgo, firstLine(p.Errors[0].Msg))
	}
	return fail(model.FailureOther, firstLine(p.Errors[0].Msg))
}

// blamed returns the failure of the imported package that an error is about, if it
// failed.
func (c classifier) blamed(p *packages.Package, message string) *model.LoadFailure {
	if m := otherByPath.FindStringSubmatch(message); m != nil {
		return c.failures[m[1]]
	}
	if strings.Contains(message, "invalid type") { // the consequence of an earlier error
		return c.brokenImport(p)
	}
	m := otherByName.FindStringSubmatch(message)
	if m == nil {
		return nil
	}
	name := cmp.Or(m[1], m[2])
	for _, f := range p.Syntax {
		for _, spec := range f.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			dep := p.Imports[path]
			if dep == nil || c.failures[dep.PkgPath] == nil {
				continue
			}
			if spec.Name != nil && spec.Name.Name == name || dep.Name == name {
				return c.failures[dep.PkgPath]
			}
		}
	}
	return nil
}

// brokenImport returns a failure among the dependencies, or nil. Those of the imported
// packages themselves are preferred, then environmental ones, then the first path.
func (c classifier) brokenImport(p *packages.Package) *model.LoadFailure {
	rank := func(f *model.LoadFailure) int {
		if f.Kind.Environmental() {
			return 0
		}
		return 1
	}
	for _, from := range []map[string]*model.LoadFailure{c.failures, c.tainted} {
		var found []*model.LoadFailure
		for _, dep := range p.Imports {
			if f := from[dep.PkgPath]; f != nil {
				found = append(found, f)
			}
		}
		if len(found) > 0 {
			return slices.MinFunc(found, func(a, b *model.LoadFailure) int {
				return cmp.Or(rank(a)-rank(b), strings.Compare(a.Package, b.Package))
			})
		}
	}
	return nil
}

func importsC(p *packages.Package) bool {
	return slices.ContainsFunc(p.Syntax, func(f *ast.File) bool {
		return slices.ContainsFunc(f.Imports, func(i *ast.ImportSpec) bool { return i.Path.Value == `"C"` || i.Path.Value == "`C`" })
	})
}

// firstLine returns the first line of an error that says something. The go command puts
// "# package" above the output of the C compiler, and a line ending in a colon ("In function
// ‘f’:", "Assembler messages:") only announces the next one. Names of temporary files are
// replaced as they differ in every run.
func firstLine(message string) string {
	first := ""
	for line := range strings.Lines(message) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "# ") {
			continue
		}
		if first == "" {
			first = line
		}
		if !strings.HasSuffix(line, ":") {
			first = line
			break
		}
	}
	if first == "" {
		first = strings.TrimSpace(message)
	}
	tmp := regexp.QuoteMeta(filepath.Clean(os.TempDir()) + string(filepath.Separator))
	first = regexp.MustCompile(tmp+`cc\w{6}\b`).ReplaceAllString(first, "<temporary file>")
	return regexp.MustCompile(tmp+`(go-build|cgo-gcc-input-)\d+`).ReplaceAllString(first, "<temporary file>")
}

// missingGenerated returns the first error that shows that generated code is missing, or
// "". For that, the package needs a //go:generate directive and has to use something that
// none of its files has. If it is in a file that is not built, the configuration is the
// problem and not the environment.
func missingGenerated(p *packages.Package) string {
	if p.Module == nil || len(p.GoFiles) == 0 {
		return "" // the standard library comes with its generated code
	}
	generate, declared := scanDir(filepath.Dir(p.GoFiles[0]))
	if !generate {
		return ""
	}
	for _, e := range p.Errors {
		if missingEmbed.MatchString(e.Msg) {
			return firstLine(e.Msg)
		}
		if m := ownUndefined.FindStringSubmatch(e.Msg); m != nil && !declared[m[1]] {
			return firstLine(e.Msg)
		}
		// The type can be from another package, but then the message has its name.
		if m := memberUndefined.FindStringSubmatch(e.Msg); m != nil && !declared[m[1]] && !otherByName.MatchString(e.Msg) {
			return firstLine(e.Msg)
		}
	}
	return ""
}

// scanDir reports whether any Go file in a directory has a //go:generate directive, and
// which functions, methods, types, variables and constants they declare. Files that are
// not built count, too, except for declarations in tests.
func scanDir(dir string) (generate bool, declared map[string]bool) {
	declared = map[string]bool{}
	names, _ := filepath.Glob(filepath.Join(dir, "*.go"))
	for _, name := range names {
		src, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		for line := range bytes.Lines(src) {
			generate = generate || bytes.HasPrefix(line, []byte("//go:generate "))
		}
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, _ := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
		if f == nil {
			continue
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				declared[d.Name.Name] = true
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						declared[spec.Name.Name] = true
					case *ast.ValueSpec:
						for _, n := range spec.Names {
							declared[n.Name] = true
						}
					}
				}
			}
		}
	}
	return generate, declared
}

// hasInvalidTypes reports whether the package uses something of a failed dependency whose
// type is unknown. The type checker reports no errors for that, but the package has no
// complete type information.
func hasInvalidTypes(p *packages.Package) bool {
	invalid := func(t types.Type) bool { return t == nil || t == types.Typ[types.Invalid] }
	for _, objects := range []map[*ast.Ident]types.Object{p.TypesInfo.Defs, p.TypesInfo.Uses} {
		for _, obj := range objects {
			switch obj.(type) {
			case nil, *types.PkgName, *types.Label, *types.Builtin: // have no type
			default:
				if invalid(obj.Type()) {
					return true
				}
			}
		}
	}
	for _, tv := range p.TypesInfo.Types {
		if !tv.IsVoid() && !tv.IsBuiltin() && invalid(tv.Type) {
			return true
		}
	}
	found := false
	for _, f := range p.Syntax {
		ast.Inspect(f, func(n ast.Node) bool {
			if guard, ok := n.(*ast.TypeAssertExpr); ok && guard.Type == nil {
				return true // the x.(type) of a type switch has no type
			}
			switch n := n.(type) {
			case *ast.CallExpr, *ast.BinaryExpr, *ast.UnaryExpr, *ast.IndexExpr, *ast.SliceExpr, *ast.TypeAssertExpr:
				if _, ok := p.TypesInfo.Types[n.(ast.Expr)]; !ok {
					found = true
				}
			}
			return !found
		})
	}
	return found
}

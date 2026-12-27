package callgraph

import (
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/cha"
	"golang.org/x/tools/go/ssa"

	"github.com/RauhoferE/polygo/internal/model"
)

// callees returns the functions that caller calls, sorted. Names are like main.F or
// (main.T).M.
func callees(t *testing.T, g *callgraph.Graph, caller string) []string {
	t.Helper()
	short := func(f *ssa.Function) string {
		return strings.ReplaceAll(strings.ReplaceAll(f.String(), app+"/", ""), app+".", "main.")
	}
	var names []string
	found := false
	for f, n := range g.Nodes {
		if f == nil || short(f) != caller {
			continue
		}
		found = true
		for _, e := range n.Out {
			names = append(names, short(e.Callee.Func))
		}
	}
	if !found {
		t.Errorf("no function %s", caller)
	}
	slices.Sort(names)
	return names
}

func TestBuild(t *testing.T) {
	const animals = `
type Animal interface{ Sound() }
type Dog struct{}
type Cat struct{}

func (Dog) Sound() { bark() }
func (Cat) Sound() {}
func bark()        {}
func speak(a Animal) { a.Sound() }
`
	for _, tt := range []struct {
		name, src, caller string
		cha, want         []string // callees according to CHA only, and in the result
	}{
		{
			"direct", "func main() { f() }\nfunc f() {}\nfunc g() {}\n", "main.main",
			[]string{"main.f"}, []string{"main.f"},
		},
		{
			"interface, one type used", animals + "var other any = Cat{}\nfunc main() { speak(Dog{}) }\n", "main.speak",
			[]string{"(*main.Cat).Sound", "(*main.Dog).Sound", "(main.Cat).Sound", "(main.Dog).Sound"}, []string{"(main.Dog).Sound"},
		},
		{
			"interface, both used", animals + "func main() { speak(Dog{}); speak(Cat{}) }\n", "main.speak",
			[]string{"(*main.Cat).Sound", "(*main.Dog).Sound", "(main.Cat).Sound", "(main.Dog).Sound"}, []string{"(main.Cat).Sound", "(main.Dog).Sound"},
		},
		{
			"call in a method", animals + "func main() { speak(Dog{}) }\n", "(main.Dog).Sound",
			[]string{"main.bark"}, []string{"main.bark"},
		},
		{
			"closure", "func main() { n := 0; run(func() { n++ }) }\nfunc run(f func()) { f() }\nfunc other() func() { return func() {} }\n", "main.run",
			[]string{"main.main", "main.main$1", "main.other$1"}, []string{"main.main$1"},
		},
		{
			"function value in a field", "type S struct{ f func() }\nfunc main() { s := S{a}; s.f() }\nfunc a() {}\nfunc b() {}\nvar unused = b\n", "main.main",
			[]string{"main.a", "main.b", "main.main"}, []string{"main.a"},
		},
		{
			"generics", "func main() { G(A{}) }\ntype I interface{ M() }\ntype A struct{}\ntype B struct{}\nfunc (A) M() {}\nfunc (B) M() {}\nfunc G[T I](x T) { x.M() }\n", "main.G[main.A]",
			[]string{"(main.A).M"}, []string{"(main.A).M"},
		},
		{
			"interface, other type in dead code", animals + "func main() { speak(Dog{}) }\nfunc dead() { speak(Cat{}) }\n", "main.speak",
			[]string{"(*main.Cat).Sound", "(*main.Dog).Sound", "(main.Cat).Sound", "(main.Dog).Sound"}, []string{"(main.Dog).Sound"},
		},
		{
			// CHA lets the Dog flow into B.Visit, so that only the second round of VTA can
			// remove it.
			"two rounds", animals + `
type Visitor interface{ Visit(Animal) }
type A struct{}
type B struct{}
func (A) Visit(Animal)   {}
func (B) Visit(a Animal) { a.Sound() }
func visitDog(v Visitor) { v.Visit(Dog{}) }
func visitCat(v Visitor) { v.Visit(Cat{}) }
func main() { visitDog(A{}); visitCat(B{}) }
`, "(main.B).Visit",
			[]string{"(*main.Cat).Sound", "(*main.Dog).Sound", "(main.Cat).Sound", "(main.Dog).Sound"}, []string{"(main.Cat).Sound"},
		},
		{
			"wrapper", animals + "type Puppy struct{ Dog }\nfunc main() { speak(Puppy{}) }\n", "main.speak",
			[]string{"(*main.Cat).Sound", "(*main.Dog).Sound", "(*main.Puppy).Sound", "(main.Cat).Sound", "(main.Dog).Sound", "(main.Puppy).Sound"}, []string{"(main.Dog).Sound"},
		},
		{
			"go and defer", "func main() { go f(); defer g() }\nfunc f() {}\nfunc g() {}\n", "main.main",
			[]string{"main.f", "main.g"}, []string{"main.f", "main.g"},
		},
	} {
		dir := writeModule(t, map[string]string{"main.go": "package main\n\n" + tt.src})
		g := Build(load(t, dir, host(false), app), nil)
		if got := callees(t, cha.CallGraph(g.Program), tt.caller); !slices.Equal(got, tt.cha) {
			t.Errorf("%s: CHA: %s calls %v, want %v", tt.name, tt.caller, got, tt.cha)
		}
		if got := callees(t, g.Calls, tt.caller); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %s calls %v, want %v", tt.name, tt.caller, got, tt.want)
		}
	}
}

// TestBuildFailed has packages that failed: the ones that import them stay in the graph,
// with the calls into them.
func TestBuildFailed(t *testing.T) {
	dir := writeModule(t, environment())
	t.Setenv("CC", filepath.Join(dir, "no-compiler"))
	g := Build(load(t, dir, host(true), environmentPaths...), nil)
	for caller, want := range map[string][]string{
		"cmd.main": {"plain.F", "usecgo.F", "usegen.F"},
		"usegen.F": {"gen.F"},
		"usecgo.F": {"cgo.F", "cgo.G"},
		"plain.F":  {"strings.ToUpper"},
		"gen.F":    nil, // failed, so its calls are unknown
	} {
		if got := callees(t, g.Calls, caller); !slices.Equal(got, want) {
			t.Errorf("%s calls %v, want %v", caller, got, want)
		}
	}

	if g := Build(&Loaded{}, nil); g != nil {
		t.Errorf("got a graph without packages: %v", g)
	}
}

// buildSample returns the call graph of a sample, with the files conditional that have
// something after an underscore in their names.
func buildSample(t *testing.T, dir string, v model.BuildVector, paths ...string) *callgraph.Graph {
	t.Helper()
	conditional := map[string]bool{}
	err := filepath.WalkDir(dir, func(name string, _ fs.DirEntry, err error) error {
		conditional[name] = strings.Contains(filepath.Base(name), "_")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return Build(load(t, dir, v, paths...), conditional).Calls
}

// TestLifting has a path to vuln that only exists with the tags a and b, but no sample with
// both. It has to be in the merged graph, so each sample must also have the calls of
// functions that only the other sample reaches.
//
// The skipped cases have a dynamic call in helper, which is in an unconditional file and
// not reached in the sample that has the callee.
func TestLifting(t *testing.T) {
	const vuln = "package vuln\n\nfunc F() {}\n"
	const importVuln = "import \"example.com/app/vuln\"\n\n"
	const callsHelper = "//go:build a\n\npackage main\n\nfunc foo() { helper() }\n"
	const foo = "//go:build !a\n\npackage main\n\nfunc foo() {}\n"
	skip := map[string]string{
		"interface call in an unconditional function": "needs interface edges",
		"function value in an unconditional function": "needs edges for function values",
		"registered type in an unconditional file":    "needs interface edges",
	}
	for name, files := range map[string]map[string]string{
		"interface call in an unconditional function": {
			"main.go":     "package main\n\nfunc main() { foo() }\n",
			"foo_a.go":    callsHelper,
			"foo_nota.go": foo,
			"helper.go":   "package main\n\ntype runner interface{ Run() }\n\nvar registry []runner\n\nfunc helper() {\n\tfor _, r := range registry {\n\t\tr.Run()\n\t}\n}\n",
			"reg_b.go":    "//go:build b\n\npackage main\n\n" + importVuln + "type plugin struct{}\n\nfunc (plugin) Run() { vuln.F() }\nfunc init() { registry = append(registry, plugin{}) }\n",
		},
		"function value in an unconditional function": {
			"main.go":     "package main\n\nfunc main() { foo() }\n",
			"foo_a.go":    callsHelper,
			"foo_nota.go": foo,
			"helper.go":   "package main\n\nvar registry []func()\n\nfunc helper() {\n\tfor _, run := range registry {\n\t\trun()\n\t}\n}\n",
			"reg_b.go":    "//go:build b\n\npackage main\n\n" + importVuln + "func run() { vuln.F() }\nfunc init() { registry = append(registry, run) }\n",
		},
		"registered type in an unconditional file": {
			"main.go":     "package main\n\nfunc main() { foo() }\n",
			"foo_a.go":    callsHelper,
			"foo_nota.go": foo,
			"helper.go":   "package main\n\n" + importVuln + "type runner interface{ Run() }\ntype plugin struct{}\n\nfunc (plugin) Run() { vuln.F() }\n\nvar registry []runner\n\nfunc helper() {\n\tfor _, r := range registry {\n\t\tr.Run()\n\t}\n}\n",
			"reg_b.go":    "//go:build b\n\npackage main\n\nfunc init() { registry = append(registry, plugin{}) }\n",
		},
		"function": {
			"main.go":     "package main\n\nfunc main() { foo() }\n",
			"foo_a.go":    "//go:build a\n\npackage main\n\nfunc foo() { bar() }\n",
			"foo_nota.go": "//go:build !a\n\npackage main\n\nfunc foo() {}\n",
			"bar_b.go":    "//go:build b\n\npackage main\n\n" + importVuln + "func bar() { vuln.F() }\n",
			"bar_notb.go": "//go:build !b\n\npackage main\n\nfunc bar() {}\n",
		},
		"method of an unexported type": {
			"main.go":     "package main\n\ntype t struct{}\n\nfunc main() { foo() }\n",
			"foo_a.go":    "//go:build a\n\npackage main\n\nfunc foo() { new(t).bar() }\n",
			"foo_nota.go": "//go:build !a\n\npackage main\n\nfunc foo() {}\n",
			"bar_b.go":    "//go:build b\n\npackage main\n\n" + importVuln + "type i interface{ m() }\ntype u struct{}\n\nfunc (u) m() { vuln.F() }\nfunc call(x i) { x.m() }\nfunc (*t) bar() { call(u{}) }\n",
			"bar_notb.go": "//go:build !b\n\npackage main\n\nfunc (*t) bar() {}\n",
		},
		"package initializer": {
			"main.go":    "package main\n\nfunc main() {}\n",
			"foo_a.go":   "//go:build a\n\npackage main\n\nimport _ \"example.com/app/p\"\n",
			"p/p.go":     "package p\n",
			"p/bar_b.go": "//go:build b\n\npackage p\n\n" + importVuln + "var _ = f()\n\nfunc f() int { vuln.F(); return 0 }\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if reason := skip[name]; reason != "" {
				t.Skip(reason)
			}
			files["vuln/vuln.go"] = vuln
			dir := writeModule(t, files)
			paths := []string{app}
			if files["p/p.go"] != "" {
				paths = append(paths, app+"/p") // the tracker has it in all samples, too
			}
			merged := map[string][]string{}
			reaches := func(calls map[string][]string) bool {
				seen := map[string]bool{}
				todo := []string{app + ".main", app + ".init"}
				for len(todo) > 0 {
					f := todo[0]
					todo = todo[1:]
					if !seen[f] {
						seen[f] = true
						todo = append(todo, calls[f]...)
					}
				}
				return seen[app+"/vuln.F"]
			}
			for _, tag := range []string{"a", "b"} { // that is, {a, !b} and {!a, b}
				own := map[string][]string{}
				for f, n := range buildSample(t, dir, host(false, tag), paths...).Nodes {
					for _, e := range n.Out {
						own[f.String()] = append(own[f.String()], e.Callee.Func.String())
					}
				}
				if reaches(own) {
					t.Errorf("vuln is already reachable with the tag %s", tag)
				}
				for f, callees := range own {
					merged[f] = append(merged[f], callees...)
				}
			}
			if !reaches(merged) {
				t.Errorf("vuln is not reachable in the merged graph %v", merged)
			}
		})
	}
}

// TestRegistered has types in unconditional files that only a conditional one converts to an
// interface. Nothing in the sample calls their methods, but they have to stay.
func TestRegistered(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"main.go": `package main

type runner interface{ Run() }

var registry []runner

func register(r runner) bool { registry = append(registry, r); return true }
func main()                  {}
func vuln()                  {}

type inInit struct{}
type inVar struct{}
type inLiteral struct{}
type pointer struct{}
type embedded struct{}
type outer struct{ embedded }
type unused struct{}

func (inInit) Run()    { vuln() }
func (inVar) Run()     { vuln() }
func (inLiteral) Run() { vuln() }
func (*pointer) Run()  { vuln() }
func (embedded) Run()  { vuln() }
func (unused) Run()    { vuln() }

func dead() { register(unused{}) }
`,
		"reg_b.go": `package main

var _ = register(inVar{})

func init() {
	register(inInit{})
	register(&pointer{})
	register(outer{})
	func() { register(inLiteral{}) }()
}
`,
	})
	g := buildSample(t, dir, host(false), app)
	for _, name := range []string{"(main.inInit).Run", "(main.inVar).Run", "(main.inLiteral).Run", "(*main.pointer).Run", "(main.embedded).Run"} {
		if got := callees(t, g, name); !slices.Equal(got, []string{"main.vuln"}) {
			t.Errorf("%s calls %v, want main.vuln", name, got)
		}
	}
	for f := range g.Nodes {
		if strings.Contains(f.String(), "unused") {
			t.Errorf("%s is in the graph, but only dead code uses it", f)
		}
	}
}

// TestConditionalGenerated has files that are compiled in another form: cgo rewrites them.
func TestConditionalGenerated(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("no gcc")
	}
	dir := writeModule(t, map[string]string{
		"main.go": "package main\n\nfunc main() {}\n",
		"c_x.go":  "package main\n\n// int f(void) { return 1; }\nimport \"C\"\n\nfunc unused() { g(int(C.f())) }\nfunc g(int) {}\n",
	})
	if got := callees(t, buildSample(t, dir, host(true), app), "main.unused"); !slices.Contains(got, "main.g") {
		t.Errorf("unused calls %v, want main.g", got)
	}
}

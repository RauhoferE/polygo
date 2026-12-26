package logic

import (
	"go/build"
	"go/build/constraint"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// The variables of most tests: few enough to try all configurations.
var (
	testGOOS   = []string{"android", "linux", "windows"}
	testGOARCH = []string{"amd64", "arm64"}
	testTags   = []string{"a", "b", "c"}
)

func testRegistry(t *testing.T) *Registry {
	t.Helper()
	return newRegistry(t, testGOOS, testGOARCH, testTags)
}

func newRegistry(t *testing.T, goos, goarch, tags []string) *Registry {
	t.Helper()
	reg, err := NewRegistry(goos, goarch, tags)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func newManager(t *testing.T, reg *Registry) *Manager {
	t.Helper()
	m, err := NewManager(reg)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func parse(t *testing.T, line string) constraint.Expr {
	t.Helper()
	x, err := constraint.Parse("//go:build " + line)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// configurations returns every assignment of the variables, also those with several
// GOOS or none.
func configurations(reg *Registry) []Model {
	names := reg.Names()
	all := make([]Model, 1<<len(names))
	for bits := range all {
		for i, name := range names {
			if bits>>i&1 == 1 {
				all[bits] = append(all[bits], name)
			}
		}
	}
	return all
}

// holds reports whether the BDD holds in a configuration, by walking it.
func (m *Manager) holds(f BDD, config Model) bool {
	for f != m.True() && f != m.False() {
		v, low, high := m.children(f)
		if f = low; slices.Contains(config, m.reg.names[v]) {
			f = high
		}
	}
	return f == m.True()
}

// holds reports whether the literal is true in a configuration, by fixing all
// variables. It also checks that the formula and its negation are not both possible,
// which would be an incomplete definition.
func (s *Solver) holds(t *testing.T, f Lit, config Model) bool {
	t.Helper()
	fixed := make([]Lit, 0, len(s.reg.names)+1)
	for _, name := range s.reg.names {
		v := s.Var(name)
		if !slices.Contains(config, name) {
			v = -v
		}
		fixed = append(fixed, v)
	}
	yes, no := s.Satisfiable(append(fixed, f)...), s.Satisfiable(append(fixed, -f)...)
	if yes == no {
		t.Fatalf("%v: formula possible=%v, negation possible=%v", config, yes, no)
	}
	return yes
}

func randomExpr(rnd *rand.Rand, tags []string, depth int) constraint.Expr {
	if depth == 0 || rnd.IntN(6) == 0 {
		return &constraint.TagExpr{Tag: tags[rnd.IntN(len(tags))]}
	}
	switch x := randomExpr(rnd, tags, depth-1); rnd.IntN(3) {
	case 0:
		return &constraint.NotExpr{X: x}
	case 1:
		return &constraint.AndExpr{X: x, Y: randomExpr(rnd, tags, depth-1)}
	default:
		return &constraint.OrExpr{X: x, Y: randomExpr(rnd, tags, depth-1)}
	}
}

func TestRegistry(t *testing.T) {
	want := []string{"android", "linux", "windows", "amd64", "arm64", "cgo", "a", "goexperiment.boringcrypto", "netgo"}
	inputs := [][3][]string{
		{{"android", "linux", "windows"}, {"amd64", "arm64"}, {"a", "boringcrypto", "netgo"}},
		{{"windows", "linux", "android", "linux"}, {"arm64", "amd64", "arm64"},
			{"netgo", "unix", "linux", "goexperiment.boringcrypto", "cgo", "a", "boringcrypto", "arm64", "a"}},
	}
	for _, in := range inputs {
		before := slices.Clone(in[0])
		reg := newRegistry(t, in[0], in[1], in[2])
		if got := reg.Names(); !slices.Equal(got, want) {
			t.Errorf("Names() = %v, want %v", got, want)
		}
		if got := slices.Concat(reg.GOOS(), reg.GOARCH(), []string{Cgo}, reg.Tags()); !slices.Equal(got, want) {
			t.Errorf("the groups are %v, want %v", got, want)
		}
		if len(reg.GOOS()) != 3 || len(reg.GOARCH()) != 2 {
			t.Errorf("GOOS() = %v, GOARCH() = %v", reg.GOOS(), reg.GOARCH())
		}
		if !slices.Equal(in[0], before) {
			t.Errorf("the input changed to %v", in[0])
		}
	}

	for _, in := range [][3][]string{
		{{"linux"}, {"linux"}, nil},
		{{"cgo"}, {"amd64"}, nil},
		{{"linux"}, {"unix"}, nil},
		{{"linux"}, {"amd64"}, {""}},
	} {
		if _, err := NewRegistry(in[0], in[1], in[2]); err == nil {
			t.Errorf("no error for %q", in)
		}
	}
}

func TestTags(t *testing.T) {
	got := Tags(parse(t, "linux && !(b || a)"), nil, parse(t, "a || cgo"))
	if want := []string{"a", "b", "cgo", "linux"}; !slices.Equal(got, want) {
		t.Errorf("Tags() = %v, want %v", got, want)
	}
}

// TestUnixOS compares the list with the one of the toolchain.
func TestUnixOS(t *testing.T) {
	goroot, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(goroot)), "src/internal/syslist/syslist.go"))
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(string(src), "var UnixOS = map[string]bool{")
	if !ok {
		t.Fatal("no UnixOS in syslist.go")
	}
	list, _, _ = strings.Cut(list, "\n}")
	var want []string
	for _, m := range regexp.MustCompile(`"(\w+)":\s*true`).FindAllStringSubmatch(list, -1) {
		want = append(want, m[1])
	}
	slices.Sort(want)
	if !slices.Equal(unixOS, want) {
		t.Errorf("unixOS = %v, the toolchain has %v", unixOS, want)
	}
}

// TestTagRules checks the tags that more than one GOOS satisfies.
func TestTagRules(t *testing.T) {
	goos := []string{"android", "darwin", "illumos", "ios", "linux", "plan9", "solaris", "windows"}
	reg := newRegistry(t, goos, []string{"amd64"}, []string{"boringcrypto", "hurd", "nacl"})
	m, s := newManager(t, reg), NewSolver(reg)
	for tag, want := range map[string][]string{
		"linux":                     {"android", "linux"},
		"android":                   {"android"},
		"darwin":                    {"darwin", "ios"},
		"ios":                       {"ios"},
		"solaris":                   {"illumos", "solaris"},
		"illumos":                   {"illumos"},
		"unix":                      {"android", "darwin", "illumos", "ios", "linux", "solaris"},
		"windows":                   {"windows"},
		"amd64":                     {"amd64"},
		"cgo":                       {"cgo"},
		"nacl":                      {"nacl"},
		"hurd":                      {"hurd"},
		"boringcrypto":              {"goexperiment.boringcrypto"},
		"goexperiment.boringcrypto": {"goexperiment.boringcrypto"},
	} {
		x := &constraint.TagExpr{Tag: tag}
		f, err := m.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		g, err := s.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		if !m.Equivalent(f, m.Or(m.Vars(want...)...)) {
			t.Errorf("BDD of %s is not the disjunction of %v", tag, want)
		}
		if !s.Equivalent(g, s.Or(s.Vars(want...)...)) {
			t.Errorf("CNF of %s is not the disjunction of %v", tag, want)
		}
		for _, name := range reg.Names() {
			if got := reg.Eval(x, Model{name}); got != slices.Contains(want, name) {
				t.Errorf("%s with only %s is %v", tag, name, got)
			}
		}
	}

	// Without a Unix among the GOOS values, unix is not an unknown tag but false.
	reg = newRegistry(t, []string{"windows"}, []string{"amd64"}, nil)
	m, s = newManager(t, reg), NewSolver(reg)
	if f, err := m.Expr(parse(t, "unix")); err != nil || m.Satisfiable(f) {
		t.Errorf("BDD of unix on windows only: satisfiable or error %v", err)
	}
	if f, err := s.Expr(parse(t, "unix")); err != nil || s.Satisfiable(f) {
		t.Errorf("CNF of unix on windows only: satisfiable or error %v", err)
	}
}

// TestGoBuild compares the evaluation of tags with go/build, for every GOOS and
// tag, and for tags of other names set with -tags.
func TestGoBuild(t *testing.T) {
	goos := []string{"android", "darwin", "illumos", "ios", "linux", "solaris", "windows"}
	goarch := []string{"amd64", "arm64"}
	reg := newRegistry(t, goos, goarch, []string{"a", "boringcrypto", "hurd", "nacl"})
	for _, os := range goos {
		for _, set := range append(reg.Tags(), "", Cgo) {
			config := Model{os, "arm64"}
			ctx := build.Context{GOOS: os, GOARCH: "arm64", Compiler: "gc", CgoEnabled: set == Cgo}
			if set != "" {
				config = append(config, set)
			}
			if set != "" && set != Cgo {
				ctx.BuildTags = []string{set}
			}
			for _, tag := range append(reg.Names(), "unix", "boringcrypto") {
				ctx.OpenFile = func(string) (io.ReadCloser, error) {
					return io.NopCloser(strings.NewReader("//go:build " + tag + "\n\npackage p\n")), nil
				}
				want, err := ctx.MatchFile("dir", "file.go")
				if err != nil {
					t.Fatal(err)
				}
				if got := reg.Eval(&constraint.TagExpr{Tag: tag}, config); got != want {
					t.Errorf("%s in %v is %v, go/build says %v", tag, config, got, want)
				}
			}
		}
	}
}

func TestExprErrors(t *testing.T) {
	reg := testRegistry(t)
	m, s := newManager(t, reg), NewSolver(reg)
	for _, line := range []string{"other", "!other", "a && other", "other || a"} {
		if _, err := m.Expr(parse(t, line)); err == nil || !strings.Contains(err.Error(), `"other"`) {
			t.Errorf("BDD of %s: error %v", line, err)
		}
		if _, err := s.Expr(parse(t, line)); err == nil || !strings.Contains(err.Error(), `"other"`) {
			t.Errorf("CNF of %s: error %v", line, err)
		}
	}
	if f, err := m.Expr(nil); err != nil || f != m.True() {
		t.Errorf("the BDD without a constraint is not True, error %v", err)
	}
	if f, err := s.Expr(nil); err != nil || f != s.True() {
		t.Errorf("the CNF without a constraint is not True, error %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Error("no panic for an unknown variable")
		}
	}()
	m.Var("other")
}

// TestExprExhaustive evaluates expressions in every configuration.
func TestExprExhaustive(t *testing.T) {
	reg := testRegistry(t)
	m := newManager(t, reg)
	configs := configurations(reg)
	for _, line := range []string{
		"a", "!a", "a && b", "a || b", "a && !a", "a || !a", "linux && !android", "unix && !cgo",
		"(linux && amd64) || (windows && !(b || cgo))", "!(a && (b || !c)) || (linux && windows)",
	} {
		x, s := parse(t, line), NewSolver(reg)
		f, err := m.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		g, err := s.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		for _, config := range configs {
			want := reg.Eval(x, config)
			if got := m.holds(f, config); got != want {
				t.Errorf("BDD of %s in %v is %v, want %v", line, config, got, want)
			}
			if got := s.holds(t, g, config); got != want {
				t.Errorf("CNF of %s in %v is %v, want %v", line, config, got, want)
			}
		}
	}
}

// TestExprAgree converts random expressions to a BDD and to CNF separately. Both
// have to agree with a search through all configurations, and both models have to
// satisfy the expression.
func TestExprAgree(t *testing.T) {
	reg := testRegistry(t)
	m := newManager(t, reg)
	configs := configurations(reg)
	rnd := rand.New(rand.NewPCG(1, 2))
	tags := append(reg.Names(), "unix")
	unsat := 0
	for range 1000 {
		// Conjunctions, as random expressions are rarely unsatisfiable.
		x := randomExpr(rnd, tags, 3)
		for range rnd.IntN(6) {
			x = &constraint.AndExpr{X: x, Y: randomExpr(rnd, tags, 2)}
		}
		want := slices.ContainsFunc(configs, func(c Model) bool { return reg.Eval(x, c) })
		if !want {
			unsat++
		}

		f, err := m.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		s := NewSolver(reg)
		g, err := s.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		if m.Satisfiable(f) != want || s.Satisfiable(g) != want {
			t.Fatalf("%s: BDD satisfiable=%v, CNF satisfiable=%v, want %v", x, m.Satisfiable(f), s.Satisfiable(g), want)
		}
		fromBDD, ok := m.Model(f)
		if ok != want || ok && !reg.Eval(x, fromBDD) {
			t.Fatalf("%s: model %v, %v of the BDD", x, fromBDD, ok)
		}
		fromCNF, ok := s.Model(g)
		if ok != want || ok && !reg.Eval(x, fromCNF) {
			t.Fatalf("%s: model %v, %v of the CNF", x, fromCNF, ok)
		}

		// Round trip: expression → BDD → CNF → SAT model.
		s = NewSolver(reg)
		roundTrip, ok := s.Model(s.bdd(m, f, map[BDD]Lit{}))
		if ok != want || ok && !reg.Eval(x, roundTrip) {
			t.Fatalf("%s: model %v, %v of the BDD as CNF", x, roundTrip, ok)
		}
	}
	if unsat < 100 || unsat > 900 {
		t.Errorf("%d of 1000 expressions are unsatisfiable, the test needs both kinds", unsat)
	}
}

// bdd converts a BDD to CNF. Only tests need it, see the package comment.
func (s *Solver) bdd(m *Manager, f BDD, memo map[BDD]Lit) Lit {
	switch f {
	case m.True():
		return s.True()
	case m.False():
		return s.False()
	}
	if lit, ok := memo[f]; ok {
		return lit
	}
	v, low, high := m.children(f)
	x := s.variable(v)
	lit := s.Or(s.And(x, s.bdd(m, high, memo)), s.And(-x, s.bdd(m, low, memo)))
	memo[f] = lit
	return lit
}

// TestOperations checks each operation in every configuration.
func TestOperations(t *testing.T) {
	reg := newRegistry(t, []string{"linux"}, []string{"amd64"}, []string{"a", "b", "c", "d"})
	names := []string{"a", "b", "c", "d"}
	m, s := newManager(t, reg), NewSolver(reg)
	fs, gs := m.Vars(names...), s.Vars(names...)

	type test struct {
		name string
		bdd  BDD
		cnf  Lit
		want func(on []bool, n int) bool // values of a to d, and how many are true
	}
	tests := []test{
		{"true", m.True(), s.True(), func([]bool, int) bool { return true }},
		{"false", m.False(), s.False(), func([]bool, int) bool { return false }},
		{"var", m.Var("a"), s.Var("a"), func(on []bool, _ int) bool { return on[0] }},
		{"not", m.Not(fs[0]), s.Not(gs[0]), func(on []bool, _ int) bool { return !on[0] }},
		{"implies", m.Implies(fs[0], fs[1]), s.Implies(gs[0], gs[1]), func(on []bool, _ int) bool { return !on[0] || on[1] }},
		{"iff", m.Iff(fs[0], fs[1]), s.Iff(gs[0], gs[1]), func(on []bool, _ int) bool { return on[0] == on[1] }},
		{"twice", m.ExactlyOne(fs[0], fs[0], fs[1]), s.ExactlyOne(gs[0], gs[0], gs[1]), func(on []bool, _ int) bool { return !on[0] && on[1] }},
	}
	for _, k := range []int{0, 1, 2, 3, 4} {
		first := func(on []bool) (n int) {
			for _, v := range on[:k] {
				if v {
					n++
				}
			}
			return n
		}
		tests = append(tests,
			test{"and", m.And(fs[:k]...), s.And(gs[:k]...), func(on []bool, _ int) bool { return first(on) == k }},
			test{"or", m.Or(fs[:k]...), s.Or(gs[:k]...), func(on []bool, _ int) bool { return first(on) > 0 }},
			test{"at most one", m.AtMostOne(fs[:k]...), s.AtMostOne(gs[:k]...), func(on []bool, _ int) bool { return first(on) <= 1 }},
			test{"exactly one", m.ExactlyOne(fs[:k]...), s.ExactlyOne(gs[:k]...), func(on []bool, _ int) bool { return first(on) == 1 }},
		)
	}
	for _, config := range configurations(reg) {
		on, n := make([]bool, len(names)), 0
		for i, name := range names {
			if on[i] = slices.Contains(config, name); on[i] {
				n++
			}
		}
		for i, test := range tests {
			want := test.want(on, n)
			if got := m.holds(test.bdd, config); got != want {
				t.Errorf("%d: BDD of %s in %v is %v, want %v", i, test.name, config, got, want)
			}
			if got := s.holds(t, test.cnf, config); got != want {
				t.Errorf("%d: CNF of %s in %v is %v, want %v", i, test.name, config, got, want)
			}
		}
	}
}

func TestEquivalent(t *testing.T) {
	reg := testRegistry(t)
	m, s := newManager(t, reg), NewSolver(reg)
	for _, test := range []struct {
		x, y string
		want bool
	}{
		{"!(a && b)", "!a || !b", true},
		{"a && (b || c)", "(a && b) || (a && c)", true},
		{"a || !a", "b || !b", true},
		{"a && !a", "b && !b", true},
		{"unix", "linux", true}, // the only ones here are linux and android
		{"a", "b", false},
		{"a", "!a", false},
		{"a && b", "a || b", false},
		{"android", "linux", false},
	} {
		x, y := parse(t, test.x), parse(t, test.y)
		fx, err1 := m.Expr(x)
		fy, err2 := m.Expr(y)
		gx, err3 := s.Expr(x)
		gy, err4 := s.Expr(y)
		for _, err := range []error{err1, err2, err3, err4} {
			if err != nil {
				t.Fatal(err)
			}
		}
		if got := m.Equivalent(fx, fy); got != test.want {
			t.Errorf("BDDs of %s and %s equivalent: %v", x, y, got)
		}
		if got := s.Equivalent(gx, gy); got != test.want {
			t.Errorf("CNF of %s and %s equivalent: %v", x, y, got)
		}
	}
}

// TestReach is the check Φ ∧ R(v) with a small Φ.
func TestReach(t *testing.T) {
	reg := testRegistry(t)
	m, s := newManager(t, reg), NewSolver(reg)
	phi := m.And(m.ExactlyOne(m.Vars(reg.GOOS()...)...), m.ExactlyOne(m.Vars(reg.GOARCH()...)...),
		m.Implies(m.Var("windows"), m.Not(m.Var(Cgo))))
	s.Assert(s.And(s.ExactlyOne(s.Vars(reg.GOOS()...)...), s.ExactlyOne(s.Vars(reg.GOARCH()...)...),
		s.Implies(s.Var("windows"), s.Not(s.Var(Cgo)))))
	for _, test := range []struct {
		line string
		want Model // nil: unreachable
	}{
		{"linux", Model{"linux", "arm64"}},
		{"linux && !android && amd64 && b", Model{"linux", "amd64", "b"}},
		{"android && cgo", Model{"android", "arm64", "cgo"}},
		{"windows || cgo", Model{"windows", "arm64"}},
		{"windows && cgo", nil},
		{"windows && linux", nil},
		{"!amd64 && !arm64", nil},
	} {
		x := parse(t, test.line)
		f, err := m.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		g, err := s.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := m.Model(m.And(phi, f)); ok != (test.want != nil) || !slices.Equal(got, test.want) {
			t.Errorf("BDD model of %s: %v, %v, want %v", x, got, ok, test.want)
		}
		// Another solver may find another model, but it has to be a valid one.
		if got, ok := s.Model(g); ok != (test.want != nil) || ok && (!reg.Eval(x, got) || !m.holds(phi, got)) {
			t.Errorf("SAT model of %s: %v, %v, want one like %v", x, got, ok, test.want)
		}
	}
}

// TestAssertAndAssume mixes assertions with changing assumptions, which the Assume
// of gophersat gets wrong.
func TestAssertAndAssume(t *testing.T) {
	reg := testRegistry(t)
	configs := configurations(reg)
	rnd := rand.New(rand.NewPCG(3, 4))
	for range 50 {
		s := NewSolver(reg)
		asserted := []constraint.Expr{randomExpr(rnd, reg.Names(), 0), randomExpr(rnd, reg.Names(), 2)}
		for _, x := range asserted {
			f, err := s.Expr(x)
			if err != nil {
				t.Fatal(err)
			}
			s.Assert(f)
		}
		for range 20 {
			assumed := []constraint.Expr{randomExpr(rnd, reg.Names(), 1), randomExpr(rnd, reg.Names(), 1)}
			var fs []Lit
			for _, x := range assumed {
				f, err := s.Expr(x)
				if err != nil {
					t.Fatal(err)
				}
				fs = append(fs, f)
			}
			all := func(config Model) bool {
				return !slices.ContainsFunc(slices.Concat(asserted, assumed), func(x constraint.Expr) bool { return !reg.Eval(x, config) })
			}
			model, ok := s.Model(fs...)
			if want := slices.ContainsFunc(configs, all); ok != want || ok && !all(model) {
				t.Fatalf("asserted %v, assumed %v: model %v, %v, want satisfiable=%v", asserted, assumed, model, ok, want)
			}
		}
	}

	s := NewSolver(reg)
	s.Assert(s.False())
	if s.Satisfiable() {
		t.Error("satisfiable after asserting False")
	}
}

func TestSize(t *testing.T) {
	m := newManager(t, testRegistry(t))
	for _, test := range []struct {
		name string
		f    BDD
		want int
	}{
		{"true", m.True(), 1},
		{"a", m.Var("a"), 3},
		{"a && b", m.And(m.Vars("a", "b")...), 4},
		{"a <=> b", m.Iff(m.Var("a"), m.Var("b")), 5},
		{"a <=> b <=> c", m.Iff(m.Iff(m.Var("a"), m.Var("b")), m.Var("c")), 7},
	} {
		if got := m.Size(test.f); got != test.want {
			t.Errorf("Size(%s) = %d, want %d", test.name, got, test.want)
		}
	}
}

// TestDeterminism runs the same operations twice, with the names in another order.
func TestDeterminism(t *testing.T) {
	run := func(goos, tags []string) (ids []BDD, clauses [][]int, models []Model) {
		reg := newRegistry(t, goos, testGOARCH, tags)
		m, s := newManager(t, reg), NewSolver(reg)
		rnd := rand.New(rand.NewPCG(5, 6))
		for range 200 {
			x := randomExpr(rnd, reg.Names(), 4)
			f, err := m.Expr(x)
			if err != nil {
				t.Fatal(err)
			}
			g, err := s.Expr(x)
			if err != nil {
				t.Fatal(err)
			}
			fromBDD, _ := m.Model(f)
			fromCNF, _ := s.Model(g)
			ids, models = append(ids, f), append(models, fromBDD, fromCNF)
		}
		return ids, s.clauses, models
	}
	ids1, clauses1, models1 := run(testGOOS, testTags)
	ids2, clauses2, models2 := run([]string{"windows", "android", "linux"}, []string{"c", "a", "b", "a"})
	if !slices.Equal(ids1, ids2) {
		t.Error("the BDDs differ")
	}
	if !slices.EqualFunc(clauses1, clauses2, slices.Equal) {
		t.Error("the clauses differ")
	}
	if !slices.EqualFunc(models1, models2, slices.Equal) {
		t.Error("the models differ")
	}
}

// TestGarbageCollection checks that BDDs survive the garbage collection of Go and
// of rudd, which frees nodes when its table is full. See wrap.
func TestGarbageCollection(t *testing.T) {
	var names []string
	for c := 'a'; c <= 'x'; c++ {
		names = append(names, "t"+string(c))
	}
	reg := newRegistry(t, []string{"linux"}, []string{"amd64"}, names)
	m := newManager(t, reg)
	rnd := rand.New(rand.NewPCG(7, 8))
	exprs := make([]constraint.Expr, 3000)
	fs := make([]BDD, len(exprs))
	total := 0
	for i := range exprs {
		exprs[i] = randomExpr(rnd, names, 7)
		f, err := m.Expr(exprs[i])
		if err != nil {
			t.Fatal(err)
		}
		fs[i] = f
		total += m.Size(f)
		if i%100 == 0 {
			runtime.GC()
			time.Sleep(time.Millisecond) // for finalizers
		}
	}
	t.Logf("%d nodes in %d BDDs", total, len(fs))
	for i, x := range exprs {
		again, err := m.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		if again != fs[i] {
			t.Fatalf("the BDD of %s changed", x)
		}
		for range 20 {
			var config Model
			for _, name := range names {
				if rnd.IntN(2) == 0 {
					config = append(config, name)
				}
			}
			if m.holds(fs[i], config) != reg.Eval(x, config) {
				t.Fatalf("wrong BDD of %s in %v", x, config)
			}
		}
	}
}

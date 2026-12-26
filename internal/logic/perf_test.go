package logic

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"go/build/constraint"
	"math/rand/v2"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLibraryPerformance measures BDDs and SAT on a workload like ours and checks
// that both agree. It is optional:
//
//	POLYGO_PERF=1 go test -v -run TestLibraryPerformance ./internal/logic
func TestLibraryPerformance(t *testing.T) {
	if os.Getenv("POLYGO_PERF") == "" {
		t.Skip("set POLYGO_PERF=1 to run")
	}
	first := perfRun(t)
	second := perfRun(t)
	if first != second {
		t.Error("the two runs have different results")
	}
	t.Logf("compared %d bytes of results of two runs, SHA-256 %x", len(first), sha256.Sum256([]byte(first)))
}

type port struct {
	GOOS, GOARCH string
	CgoSupported bool
}

const (
	perfTags       = 100
	perfConditions = 500
	perfMaxNodes   = 100_000 // rudd cannot limit the size itself
)

// perfRun runs the workload once and returns all results as text.
func perfRun(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	rnd := rand.New(rand.NewPCG(1, 2))
	step := func(name string, start time.Time) {
		t.Logf("%-50s %v", name, time.Since(start).Round(time.Microsecond))
	}

	data, err := exec.CommandContext(t.Context(), "go", "tool", "dist", "list", "-json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var ports []port
	if err := json.Unmarshal(data, &ports); err != nil {
		t.Fatal(err)
	}
	var goos, goarch, tags []string
	for _, p := range ports {
		goos, goarch = append(goos, p.GOOS), append(goarch, p.GOARCH)
	}
	for i := range perfTags {
		tags = append(tags, fmt.Sprintf("tag%03d", i))
	}
	reg := newRegistry(t, goos, goarch, tags)
	goos, goarch = reg.GOOS(), reg.GOARCH()

	start := time.Now()
	m, s := newManager(t, reg), NewSolver(reg)
	phi := toolchain(m, reg, ports)
	s.Assert(toolchain(s, reg, ports))
	step(fmt.Sprintf("Φ_toolchain (%d ports, %d nodes, %d clauses)", len(ports), m.Size(phi), len(s.clauses)), start)

	// Presence conditions, about a third of which are dead by construction.
	pick := func(from []string) constraint.Expr { return &constraint.TagExpr{Tag: from[rnd.IntN(len(from))]} }
	condition := func(tags []string) constraint.Expr {
		x := pick(goos)
		switch rnd.IntN(4) {
		case 0:
			x = &constraint.AndExpr{X: x, Y: pick(goos)}
		case 1:
			x = &constraint.AndExpr{X: x, Y: pick(goarch)}
		case 2:
			x = &constraint.OrExpr{X: &constraint.NotExpr{X: x}, Y: pick(tags)}
		}
		if rnd.IntN(2) == 0 {
			x = &constraint.AndExpr{X: x, Y: &constraint.NotExpr{X: pick(tags)}}
		}
		if rnd.IntN(4) == 0 {
			x = &constraint.AndExpr{X: x, Y: &constraint.TagExpr{Tag: Cgo}}
		}
		return x
	}
	conditions := make([]constraint.Expr, perfConditions)
	for i := range conditions {
		conditions[i] = condition(tags)
	}
	// check verifies an answer without BDD or SAT and adds it to the results.
	check := func(name string, model Model, ok bool, x ...constraint.Expr) {
		if ok && (!validPort(ports, reg, model) || !slices.ContainsFunc(x, func(x constraint.Expr) bool { return reg.Eval(x, model) })) {
			t.Errorf("%s: wrong model %v", name, model)
		}
		fmt.Fprintln(&out, name, ok, model)
	}

	start = time.Now()
	alive := make([]bool, len(conditions))
	models := make([]Model, len(conditions))
	for i, x := range conditions {
		f, err := m.Expr(x)
		if err != nil {
			t.Fatal(err)
		}
		models[i], alive[i] = m.Model(m.And(phi, f))
	}
	step(fmt.Sprintf("dead-file checks with the BDD (%d)", len(conditions)), start)
	for i, x := range conditions {
		check("BDD "+x.String(), models[i], alive[i], x)
	}

	start = time.Now()
	selectors := make([]Lit, len(conditions))
	for i, x := range conditions {
		if selectors[i], err = s.Expr(x); err != nil {
			t.Fatal(err)
		}
	}
	step(fmt.Sprintf("CNF of all conditions (%d clauses, %d vars)", len(s.clauses), s.last), start)

	start = time.Now()
	dead := 0
	for i, x := range conditions {
		model, ok := s.Model(selectors[i])
		if !ok {
			dead++
		}
		if ok != alive[i] {
			t.Errorf("%s: SAT says satisfiable=%v, the BDD %v", x, ok, alive[i])
		}
		check("SAT "+x.String(), model, ok, x)
	}
	step(fmt.Sprintf("dead-file checks with SAT (%d dead)", dead), start)

	// R(v): a disjunction of paths, each a conjunction of a presence condition and
	// two tags. In the related shape the tags of a path are close to each other in
	// the variable order, like the tags of one module. In the scattered shape they
	// are random, which is the worst case for a BDD.
	for _, shape := range []struct {
		name  string
		width int // distance of the tags of a path
		paths []int
	}{
		{"related", 4, []int{50, 100, 200, 400}},
		{"related", 8, []int{50, 100, 200, 400}},
		{"scattered", perfTags, []int{10, 20, 30, 40, 50, 60, 70}},
	} {
		for _, paths := range shape.paths {
			name := fmt.Sprintf("R(v) %s/%d, %d paths", shape.name, shape.width, paths)
			terms := make([]constraint.Expr, paths)
			for i := range terms {
				first := i * (perfTags - shape.width) / paths
				near := tags[first : first+shape.width]
				terms[i] = &constraint.AndExpr{X: condition(near), Y: &constraint.AndExpr{X: pick(near), Y: pick(near)}}
			}

			start = time.Now()
			r := m.False()
			for _, x := range terms {
				f, err := m.Expr(x)
				if err != nil {
					t.Fatal(err)
				}
				r = m.Or(r, m.And(phi, f))
			}
			model, ok := m.Model(r)
			bddTime := time.Since(start)
			check(name+" BDD", model, ok, terms...)

			start = time.Now()
			direct := NewSolver(reg)
			direct.Assert(toolchain(direct, reg, ports))
			lits := make([]Lit, len(terms))
			for i, x := range terms {
				if lits[i], err = direct.Expr(x); err != nil {
					t.Fatal(err)
				}
			}
			model, okSAT := direct.Model(direct.Or(lits...))
			satTime := time.Since(start)
			check(name+" SAT", model, okSAT, terms...)
			if ok != okSAT {
				t.Errorf("%s: BDD satisfiable=%v, SAT says %v", name, ok, okSAT)
			}

			size := m.Size(r)
			fmt.Fprintln(&out, name, size)
			t.Logf("%-28s BDD %9v (%6d nodes), SAT %9v", name,
				bddTime.Round(time.Microsecond), size, satTime.Round(time.Microsecond))
			if size > perfMaxNodes {
				t.Logf("stopping here, more than %d nodes", perfMaxNodes)
				break
			}
		}
	}

	// The CNF itself has to be the same, too.
	fmt.Fprintln(&out, s.clauses)
	return out.String()
}

// formulas are the operations toolchain needs, of a Manager or a Solver.
type formulas[T any] interface {
	Var(string) T
	Vars(...string) []T
	And(...T) T
	Or(...T) T
	Implies(T, T) T
	ExactlyOne(...T) T
}

// toolchain returns Φ_toolchain: one supported port, cgo only where it is supported.
func toolchain[T any](b formulas[T], reg *Registry, ports []port) T {
	var all, cgo []T
	for _, p := range ports {
		x := b.And(b.Var(p.GOOS), b.Var(p.GOARCH))
		all = append(all, x)
		if p.CgoSupported {
			cgo = append(cgo, x)
		}
	}
	return b.And(b.ExactlyOne(b.Vars(reg.GOOS()...)...), b.ExactlyOne(b.Vars(reg.GOARCH()...)...),
		b.Or(all...), b.Implies(b.Var(Cgo), b.Or(cgo...)))
}

// validPort checks a model against Φ_toolchain without BDD or SAT.
func validPort(ports []port, reg *Registry, model Model) bool {
	count := func(names []string) (n int) {
		for _, name := range model {
			if slices.Contains(names, name) {
				n++
			}
		}
		return n
	}
	return count(reg.GOOS()) == 1 && count(reg.GOARCH()) == 1 && slices.ContainsFunc(ports, func(p port) bool {
		return slices.Contains(model, p.GOOS) && slices.Contains(model, p.GOARCH) &&
			(p.CgoSupported || !slices.Contains(model, Cgo))
	})
}

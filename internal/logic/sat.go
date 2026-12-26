package logic

import (
	"go/build/constraint"
	"slices"

	"github.com/crillab/gophersat/solver"
)

// Lit is a formula of a [Solver]: a literal that is true exactly if the formula is.
type Lit int

// Solver builds CNF over the variables of a registry and searches for models with
// SAT. Every operation defines a new variable for its result (Tseitin encoding), so
// the CNF grows linearly with the formula. It is not safe for concurrent use.
type Solver struct {
	reg     *Registry
	last    int // highest variable
	clauses [][]int
}

// NewSolver returns a solver without any constraints.
func NewSolver(reg *Registry) *Solver {
	// Variable i of the registry is i+1, as 0 is not a literal. The one after them
	// is always true.
	s := &Solver{reg: reg, last: len(reg.names) + 1}
	s.Assert(s.True())
	return s
}

func (s *Solver) variable(i int) Lit { return Lit(i + 1) }

// True returns the formula that always holds.
func (s *Solver) True() Lit { return Lit(len(s.reg.names) + 1) }

// False returns the formula that never holds.
func (s *Solver) False() Lit { return -s.True() }

// Var returns the variable of that name, which has to be registered. Unlike the
// build tag linux in an expression, the variable linux means GOOS=linux only.
func (s *Solver) Var(name string) Lit { return s.variable(s.reg.mustIndex(name)) }

// Vars returns the variables of these names.
func (s *Solver) Vars(names ...string) []Lit {
	fs := make([]Lit, len(names))
	for i, name := range names {
		fs[i] = s.Var(name)
	}
	return fs
}

// Expr converts a build constraint, nil being True. It fails if a tag is not
// registered.
func (s *Solver) Expr(expr constraint.Expr) (Lit, error) { return convert(s, s.reg, expr) }

// Not returns ¬f.
func (s *Solver) Not(f Lit) Lit { return -f }

// And returns the conjunction, True without operands.
func (s *Solver) And(fs ...Lit) Lit {
	switch len(fs) {
	case 0:
		return s.True()
	case 1:
		return fs[0]
	}
	s.last++
	and := s.last
	all := []int{and} // all of fs ⇒ and
	for _, f := range fs {
		s.clauses = append(s.clauses, []int{-and, int(f)}) // and ⇒ f
		all = append(all, -int(f))
	}
	s.clauses = append(s.clauses, all)
	return Lit(and)
}

// Or returns the disjunction, False without operands.
func (s *Solver) Or(fs ...Lit) Lit {
	not := make([]Lit, len(fs))
	for i, f := range fs {
		not[i] = -f
	}
	return -s.And(not...)
}

// Implies returns f ⇒ g.
func (s *Solver) Implies(f, g Lit) Lit { return s.Or(-f, g) }

// Iff returns f ⇔ g.
func (s *Solver) Iff(f, g Lit) Lit { return s.And(s.Implies(f, g), s.Implies(g, f)) }

// AtMostOne returns the formula that no two of fs hold.
func (s *Solver) AtMostOne(fs ...Lit) Lit {
	none, one := count(s, fs)
	return s.Or(none, one)
}

// ExactlyOne returns the formula that one of fs holds and the others do not.
func (s *Solver) ExactlyOne(fs ...Lit) Lit {
	_, one := count(s, fs)
	return one
}

// Assert restricts all following answers to configurations in which f holds.
func (s *Solver) Assert(f Lit) { s.clauses = append(s.clauses, []int{int(f)}) }

// Equivalent reports whether f and g hold in the same configurations, among those
// that satisfy the assertions.
func (s *Solver) Equivalent(f, g Lit) bool { return !s.Satisfiable(-s.Iff(f, g)) }

// Satisfiable reports whether all of fs hold together in any configuration that
// satisfies the assertions.
func (s *Solver) Satisfiable(fs ...Lit) bool {
	_, ok := s.Model(fs...)
	return ok
}

// Model returns such a configuration, if there is one.
//
// Every call starts a new gophersat solver. Its Assume, which would allow to reuse
// one, forgets the unit clauses of the problem and then returns wrong models.
func (s *Solver) Model(fs ...Lit) (Model, bool) {
	clauses := slices.Clip(s.clauses) // so that append copies it
	for _, f := range fs {
		clauses = append(clauses, []int{int(f)})
	}
	sat := solver.New(solver.ParseSliceNb(clauses, s.last))
	if sat.Solve() != solver.Sat {
		return nil, false
	}
	model := Model{}
	values := sat.Model()
	for i, name := range s.reg.names {
		if values[i] {
			model = append(model, name)
		}
	}
	return model, true
}

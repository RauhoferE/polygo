package logic

import (
	"fmt"
	"go/build/constraint"
	"runtime"

	"github.com/dalzilio/rudd"
)

// BDD is a formula of a [Manager]. Two BDDs of the same manager are equivalent
// exactly if they are ==, so a BDD can also be a map key. The zero value is False.
type BDD struct {
	id int // node in the table of rudd
}

// Manager builds BDDs over the variables of a registry. It keeps every BDD it
// returned until it is garbage itself, and is not safe for concurrent use.
type Manager struct {
	reg *Registry
	lib *rudd.BDD
}

// NewManager returns a manager without any BDDs.
func NewManager(reg *Registry) (*Manager, error) {
	// Initial sizes; the node table grows.
	lib, err := rudd.New(len(reg.names), rudd.Nodesize(1<<13), rudd.Cachesize(1<<16))
	if err != nil {
		return nil, fmt.Errorf("creating BDD manager: %w", err)
	}
	return &Manager{reg: reg, lib: lib}, nil
}

// wrap takes over a node from rudd.
//
// rudd counts the references to a node, and a finalizer on n decrements the count.
// It has to go: a BDD does not keep n alive, so rudd would free nodes in use. Keeping
// n would not be enough either, as finalizers run concurrently and the count is not
// synchronized. Without the finalizer the node just stays.
func (m *Manager) wrap(n rudd.Node) BDD {
	if m.lib.Errored() {
		// Only possible for a BDD of another manager, or without memory.
		panic("logic: " + m.lib.Error())
	}
	runtime.SetFinalizer(n, nil)
	return BDD{*n}
}

func (b BDD) node() rudd.Node { return &b.id }

func (m *Manager) variable(i int) BDD { return m.wrap(m.lib.Ithvar(i)) }

// True returns the formula that always holds.
func (m *Manager) True() BDD { return m.wrap(m.lib.True()) }

// False returns the formula that never holds.
func (m *Manager) False() BDD { return m.wrap(m.lib.False()) }

// Var returns the variable of that name, which has to be registered. Unlike the
// build tag linux in an expression, the variable linux means GOOS=linux only.
func (m *Manager) Var(name string) BDD { return m.variable(m.reg.mustIndex(name)) }

// Vars returns the variables of these names.
func (m *Manager) Vars(names ...string) []BDD {
	fs := make([]BDD, len(names))
	for i, name := range names {
		fs[i] = m.Var(name)
	}
	return fs
}

// Expr converts a build constraint, nil being True. It fails if a tag is not
// registered.
func (m *Manager) Expr(expr constraint.Expr) (BDD, error) { return convert(m, m.reg, expr) }

// Not returns ¬f.
func (m *Manager) Not(f BDD) BDD { return m.wrap(m.lib.Not(f.node())) }

// And returns the conjunction, True without operands.
func (m *Manager) And(fs ...BDD) BDD { return m.fold(rudd.OPand, m.True(), fs) }

// Or returns the disjunction, False without operands.
func (m *Manager) Or(fs ...BDD) BDD { return m.fold(rudd.OPor, m.False(), fs) }

// Implies returns f ⇒ g.
func (m *Manager) Implies(f, g BDD) BDD { return m.fold(rudd.OPimp, f, []BDD{g}) }

// Iff returns f ⇔ g.
func (m *Manager) Iff(f, g BDD) BDD { return m.fold(rudd.OPbiimp, f, []BDD{g}) }

// fold applies one operation at a time. The variadic functions of rudd would create
// nodes in between whose finalizers wrap cannot remove.
func (m *Manager) fold(op rudd.Operator, f BDD, fs []BDD) BDD {
	for _, g := range fs {
		f = m.wrap(m.lib.Apply(f.node(), g.node(), op))
	}
	return f
}

// AtMostOne returns the formula that no two of fs hold.
func (m *Manager) AtMostOne(fs ...BDD) BDD {
	none, one := count(m, fs)
	return m.Or(none, one)
}

// ExactlyOne returns the formula that one of fs holds and the others do not.
func (m *Manager) ExactlyOne(fs ...BDD) BDD {
	_, one := count(m, fs)
	return one
}

// Equivalent reports whether f and g hold in the same configurations.
func (m *Manager) Equivalent(f, g BDD) bool { return f == g }

// Satisfiable reports whether f holds in any configuration.
func (m *Manager) Satisfiable(f BDD) bool { return f != m.False() }

// Model returns a configuration in which f holds, if there is one. It is always the
// same for equivalent formulas, and variables that do not matter are false.
func (m *Manager) Model(f BDD) (Model, bool) {
	if !m.Satisfiable(f) {
		return nil, false
	}
	model := Model{}
	for f != m.True() {
		v, low, high := m.children(f)
		if m.Satisfiable(low) {
			f = low
			continue
		}
		model = append(model, m.reg.names[v])
		f = high
	}
	return model, true
}

// Size returns the number of nodes of f, including True and False.
func (m *Manager) Size(f BDD) int {
	seen := map[BDD]bool{f: true}
	for todo := []BDD{f}; len(todo) > 0; {
		f := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if f == m.True() || f == m.False() {
			continue
		}
		_, low, high := m.children(f)
		for _, g := range []BDD{low, high} {
			if !seen[g] {
				seen[g] = true
				todo = append(todo, g)
			}
		}
	}
	return len(seen)
}

// children returns the variable an inner node decides on and what remains of the
// formula if it is false and true.
func (m *Manager) children(f BDD) (v int, low, high BDD) {
	return m.lib.Label(f.node()), m.wrap(m.lib.Low(f.node())), m.wrap(m.lib.High(f.node()))
}

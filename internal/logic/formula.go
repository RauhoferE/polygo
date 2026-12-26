package logic

import (
	"fmt"
	"go/build/constraint"
)

// Formulas are the operations that [Manager] and [Solver] have in common, for code that
// builds the same formula with either of them.
type Formulas[T any] interface {
	True() T
	False() T
	Var(name string) T
	Vars(names ...string) []T
	Expr(constraint.Expr) (T, error)
	Not(T) T
	And(...T) T
	Or(...T) T
	Implies(f, g T) T
	Iff(f, g T) T
	AtMostOne(...T) T
	ExactlyOne(...T) T
}

type builder[T any] interface {
	Formulas[T]
	variable(i int) T
}

// convert builds the formula of an expression. nil means no constraint.
func convert[T any](b builder[T], reg *Registry, expr constraint.Expr) (T, error) {
	var none T
	switch x := expr.(type) {
	case nil:
		return b.True(), nil
	case *constraint.TagExpr:
		vars, err := reg.satisfying(x.Tag)
		if err != nil {
			return none, err
		}
		fs := make([]T, len(vars))
		for i, v := range vars {
			fs[i] = b.variable(v)
		}
		return b.Or(fs...), nil
	case *constraint.NotExpr:
		f, err := convert(b, reg, x.X)
		if err != nil {
			return none, err
		}
		return b.Not(f), nil
	case *constraint.AndExpr:
		f, g, err := convertBoth(b, reg, x.X, x.Y)
		if err != nil {
			return none, err
		}
		return b.And(f, g), nil
	case *constraint.OrExpr:
		f, g, err := convertBoth(b, reg, x.X, x.Y)
		if err != nil {
			return none, err
		}
		return b.Or(f, g), nil
	}
	return none, fmt.Errorf("unknown expression %T", expr)
}

func convertBoth[T any](b builder[T], reg *Registry, x, y constraint.Expr) (f, g T, err error) {
	if f, err = convert(b, reg, x); err == nil {
		g, err = convert(b, reg, y)
	}
	return f, g, err
}

// count returns the formulas "none of fs is true" and "exactly one of fs is true".
// It starts at the end, so that a BDD over variables in order grows at its root.
func count[T any](b Formulas[T], fs []T) (none, one T) {
	none, one = b.True(), b.False()
	for i := len(fs) - 1; i >= 0; i-- {
		f, not := fs[i], b.Not(fs[i])
		one = b.Or(b.And(f, none), b.And(not, one))
		none = b.And(not, none)
	}
	return none, one
}

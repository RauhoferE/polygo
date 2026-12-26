// Package logic is the Boolean logic shared by constraints, sampling, vcg and
// reach. It wraps a BDD library (rudd) and a SAT solver (gophersat), whose types
// do not appear in its API.
//
// A [Registry] fixes the variables and their order. A [Manager] builds BDDs over
// them, a [Solver] builds CNF. Both offer the same operations and convert the
// same expressions, so that one can check the other.
//
// # Φ stays a BDD
//
// Φ, the condition of the valid build configurations, and R(v), the condition
// under which v is reachable, are BDDs. Reach checks Φ ∧ R(v) on them: a BDD is
// canonical, so the conjunction is unsatisfiable exactly if it is the node False,
// and otherwise any path to True is a witness. No conversion from BDD to CNF is
// needed.
//
// Combine every part of R(v) with Φ while building it. On its own, R(v) also
// describes impossible configurations, such as two GOOS at once, and can get much
// larger. A BDD can still explode when many unrelated tags are combined, and rudd
// cannot limit its size, so callers should watch [Manager.Size].
//
// The solver is the independent check, and the way out for formulas that are too
// large as a BDD. It needs the formula itself, not its BDD.
package logic

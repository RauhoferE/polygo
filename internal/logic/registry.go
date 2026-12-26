package logic

import (
	"fmt"
	"go/build/constraint"
	"maps"
	"slices"
)

// Cgo is the name of the variable for CGO_ENABLED=1.
const Cgo = "cgo"

// unixOS are the GOOS values that satisfy the build tag unix. Copied from UnixOS in Go
// 1.27, src/internal/syslist/syslist.go, which cannot be imported.
var unixOS = []string{
	"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos",
	"ios", "linux", "netbsd", "openbsd", "solaris",
}

// Registry is the fixed list of variables: the GOOS values, the GOARCH values,
// cgo and the build tags, each group sorted by name. The order depends only on the
// set of names, which keeps BDDs, models and reports deterministic.
type Registry struct {
	names  []string
	index  map[string]int
	goos   int // number of GOOS values
	goarch int // number of GOARCH values
}

// NewRegistry returns the registry for these values, in any order and with
// duplicates allowed. Tags may include names that need no variable of their own:
// GOOS and GOARCH values, cgo and unix are left out.
//
// goos and goarch should be all values that may occur as a tag. Any other name, even
// one like nacl, is an ordinary tag that a build can set with -tags.
func NewRegistry(goos, goarch, tags []string) (*Registry, error) {
	for _, name := range slices.Concat(goos, goarch) {
		if name == Cgo || name == "unix" || slices.Contains(goos, name) && slices.Contains(goarch, name) {
			return nil, fmt.Errorf("%q cannot be a GOOS or GOARCH value", name)
		}
	}
	if slices.Contains(slices.Concat(goos, goarch, tags), "") {
		return nil, fmt.Errorf("empty variable name")
	}

	r := &Registry{index: map[string]int{}}
	add := func(names []string) int {
		names = slices.Clone(names)
		slices.Sort(names)
		n := 0
		for _, name := range slices.Compact(names) {
			if _, ok := r.index[name]; !ok {
				r.index[name] = len(r.names)
				r.names = append(r.names, name)
				n++
			}
		}
		return n
	}
	r.goos = add(goos)
	r.goarch = add(goarch)
	add([]string{Cgo})

	own := make([]string, 0, len(tags))
	for _, tag := range tags {
		if tag != "unix" {
			own = append(own, canonical(tag))
		}
	}
	add(own)
	return r, nil
}

// Names returns all variables in order.
func (r *Registry) Names() []string { return slices.Clone(r.names) }

// GOOS returns the GOOS variables in order.
func (r *Registry) GOOS() []string { return slices.Clone(r.names[:r.goos]) }

// GOARCH returns the GOARCH variables in order.
func (r *Registry) GOARCH() []string { return slices.Clone(r.names[r.goos : r.goos+r.goarch]) }

// Tags returns the build tag variables in order, without cgo.
func (r *Registry) Tags() []string { return slices.Clone(r.names[r.goos+r.goarch+1:]) }

// mustIndex returns the position of a variable. An unknown name is a bug in the
// caller, as names come from the registry.
func (r *Registry) mustIndex(name string) int {
	i, ok := r.index[name]
	if !ok {
		panic(fmt.Sprintf("logic: %q is not a registered variable", name))
	}
	return i
}

// satisfying returns the variables of which any satisfies the build tag. The rules are
// copied from matchTag in Go 1.27, src/go/build/build.go. Usually that is only the one
// of the same name, but GOOS=android, for example, also satisfies linux. A tag set with
// -tags only ever satisfies its own name, even if it is called like a GOOS.
func (r *Registry) satisfying(tag string) ([]int, error) {
	var vars []int
	if i, ok := r.index[canonical(tag)]; ok {
		vars = append(vars, i)
	}
	for i, goos := range r.names[:r.goos] {
		switch {
		case tag == "unix" && slices.Contains(unixOS, goos),
			tag == "linux" && goos == "android",
			tag == "darwin" && goos == "ios",
			tag == "solaris" && goos == "illumos":
			vars = append(vars, i)
		}
	}
	if len(vars) == 0 && tag != "unix" {
		return nil, fmt.Errorf("unknown build tag %q", tag)
	}
	return vars, nil
}

// Tags returns the names of all build tags in the expressions, sorted. A nil
// expression has none.
func Tags(exprs ...constraint.Expr) []string {
	names := map[string]bool{}
	var walk func(constraint.Expr)
	walk = func(expr constraint.Expr) {
		switch x := expr.(type) {
		case *constraint.TagExpr:
			names[x.Tag] = true
		case *constraint.NotExpr:
			walk(x.X)
		case *constraint.AndExpr:
			walk(x.X)
			walk(x.Y)
		case *constraint.OrExpr:
			walk(x.X)
			walk(x.Y)
		}
	}
	for _, x := range exprs {
		walk(x)
	}
	return slices.Sorted(maps.Keys(names))
}

// Model is a configuration that satisfies a formula: the variables that are true,
// in the order of the registry. All others are false.
type Model []string

// Eval reports whether an expression holds in a configuration, by the rules of
// go/build. nil always holds, and a tag that is not registered is not set.
func (r *Registry) Eval(expr constraint.Expr, config Model) bool {
	return expr == nil || expr.Eval(func(tag string) bool {
		vars, _ := r.satisfying(tag)
		return slices.ContainsFunc(vars, func(i int) bool { return slices.Contains(config, r.names[i]) })
	})
}

// canonical resolves the one alias among the build tags.
func canonical(tag string) string {
	if tag == "boringcrypto" {
		return "goexperiment.boringcrypto"
	}
	return tag
}

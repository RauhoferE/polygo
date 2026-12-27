package callgraph

import (
	"cmp"
	"slices"

	"golang.org/x/tools/go/packages"

	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

// FailedBuild is a package that failed in a sample, with what that depended on. It is
// expected to fail again in every configuration that is the same in these respects.
type FailedBuild struct {
	Package string
	Kind    model.FailureKind
	// Config is the whole configuration. Only the parts below count.
	Config logic.Model
	// Selection are the packages, sorted, for which it matters which files are built. This
	// is the package itself, and also its dependencies if the error can come from them.
	Selection []string
	// Platform says that GOOS, GOARCH and cgo matter. They do not if only generated code
	// is missing.
	Platform bool
	// Tags says that all user tags matter, because the error is in the standard library
	// or the whole sample failed. The selection is empty then.
	Tags bool
}

// failedBuild returns the record for a package. The reason is known if it is about this
// package and not about the whole sample.
func (tr *Tracker) failedBuild(config logic.Model, l *Loaded, reason model.LoadFailure, known bool) FailedBuild {
	b := FailedBuild{Package: reason.Package, Kind: reason.Kind, Config: config, Platform: true, Tags: true}
	if !known {
		return b
	}
	cause := cmp.Or(reason.Cause, reason.Package)
	inFiles := slices.ContainsFunc(tr.table.Files, func(f constraints.Presence) bool { return f.Package == cause })
	if !inFiles && reason.Kind != model.FailureCgo {
		return b // the standard library, where any tag can matter
	}
	b.Tags = false
	b.Platform = reason.Kind != model.FailureGenerate
	b.Selection = []string{reason.Package}
	if reason.Cause == "" && reason.Kind != model.FailureOther {
		return b
	}
	i := slices.IndexFunc(l.Failed, func(p *packages.Package) bool { return p.PkgPath == reason.Package })
	packages.Visit(l.Failed[i:i+1], nil, func(p *packages.Package) { b.Selection = append(b.Selection, p.PkgPath) })
	slices.Sort(b.Selection)
	b.Selection = slices.Compact(b.Selection)
	return b
}

// condition returns the configurations in which the package is expected to fail.
func (b FailedBuild) condition(t *constraints.Table) logic.BDD {
	m := t.Logic
	condition := m.True()
	same := func(names ...string) {
		for _, name := range names {
			v := m.Var(name)
			if !slices.Contains(b.Config, name) {
				v = m.Not(v)
			}
			condition = m.And(condition, v)
		}
	}
	if b.Platform {
		for _, name := range slices.Concat(t.Registry.GOOS(), t.Registry.GOARCH()) {
			if slices.Contains(b.Config, name) {
				same(name) // no other one can be set
			}
		}
		same(logic.Cgo, "gc")
	}
	if b.Tags {
		same(t.UserTags()...)
	}
	seen := map[logic.BDD]bool{}
	for _, f := range t.Files {
		if _, ok := slices.BinarySearch(b.Selection, f.Package); !ok || seen[f.PC] || f.Status == constraints.Mixed {
			continue
		}
		seen[f.PC] = true
		pc := f.PC
		if !t.Registry.Eval(f.Constraint(), b.Config) {
			pc = m.Not(pc)
		}
		condition = m.And(condition, pc)
	}
	return condition
}

// FailedBuilds returns the packages that failed, in the order of the samples.
func (tr *Tracker) FailedBuilds() []FailedBuild { return tr.builds }

// Failed returns the configurations in which packages are known to fail, by package path.
func (tr *Tracker) Failed() map[string]logic.BDD {
	open := map[string]bool{} // the others are not needed
	for _, f := range tr.Open() {
		open[f.Package] = true
	}
	failed := map[string]logic.BDD{}
	for _, b := range tr.builds {
		if open[b.Package] {
			failed[b.Package] = tr.table.Logic.Or(failed[b.Package], b.condition(tr.table)) // the zero value is False
		}
	}
	return failed
}

package sampling

import (
	"slices"

	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

// Sample is a valid configuration.
type Sample struct {
	Vector model.BuildVector
	Config logic.Model            // the same as variables
	Files  []constraints.Presence // the files to cover that it builds
}

// Coverage is a set of samples and what they cover.
type Coverage struct {
	Samples   []Sample
	Covered   int                    // files in at least one sample
	Uncovered []constraints.Presence // the others: dead files, and those that need gccgo if it is not available
}

// Cover computes samples such that every one of files that is not dead is built in at
// least one of them. The set is small, but not always the smallest possible. There is
// always one sample, as a program without conditional files has to be built, too.
//
// It is greedy: a sample starts with the first file that is not covered yet and takes in
// every further one that is compatible with those it already has. Only gccgo and the tag
// ignore are kept apart from files that do not need them. The result depends only
// on the parameters, including the order of files.
//
// Without gccgo, that is, if it is not installed, there are no samples with it: they
// would fail as a whole. This does not change Φ, the configurations are still valid.
//
// A file counts as built if its presence condition holds. The package it is in can still
// be one that this configuration does not import.
func Cover(t *constraints.Table, files []constraints.Presence, gccgo bool) (Coverage, error) {
	m := t.Logic
	valid := available(t, gccgo)
	open := conditions(t, files, valid, nil)
	if len(open) == 0 {
		open = []logic.BDD{m.True()}
	}
	// Decided early, so that only the files that need gccgo or ignore get a sample with
	// it. By convention, files with ignore are not made to be built with the others.
	early := []logic.BDD{m.Var("gc")}
	if slices.Contains(t.UserTags(), "ignore") {
		early = append(early, m.Not(m.Var("ignore")))
	}
	samples, err := greedy(t, files, open, valid, early)
	if err != nil {
		return Coverage{}, err
	}

	c := Coverage{Samples: samples}
	for _, f := range files {
		if slices.ContainsFunc(samples, func(s Sample) bool { return t.Registry.Eval(f.Constraint(), s.Config) }) {
			c.Covered++
		} else {
			c.Uncovered = append(c.Uncovered, f)
		}
	}
	return c, nil
}

// Retry computes samples for a second attempt at files that could not be loaded in any
// sample of Cover. As those combine as many files as possible, a file can end up in a
// sample that fails because of what another file needs.
//
// failed has, by package path, the configurations in which a package is known to fail. A
// file is only tried again in others, or not at all if there are none.
//
// Like those of Cover, the samples are valid configurations. In addition, they are as
// plain as Φ allows: beyond what the first file of a sample needs, they have no user
// tags, no cgo and the platform linux/amd64. This takes more samples than Cover for the
// same files. There is meant to be one retry only: what fails again is not analysed.
//
// The tag ignore is never set, so files that need it are left out. That they are not part
// of a normal build is an assumption about valid configurations. TODO(FR9): exclude them
// from Φ with an assumption flag instead, so that they do not count as not analysed.
func Retry(t *constraints.Table, files []constraints.Presence, failed map[string]logic.BDD, gccgo bool) ([]Sample, error) {
	m := t.Logic
	valid := available(t, gccgo)
	early := []logic.BDD{m.Var("gc")}
	for _, tag := range t.UserTags() {
		if tag == "ignore" {
			valid = m.And(valid, m.Not(m.Var(tag)))
		}
		early = append(early, m.Not(m.Var(tag)))
	}
	early = append(early, m.Not(m.Var("cgo")))
	early = append(early, platforms(m)...)
	return greedy(t, files, conditions(t, files, valid, failed), valid, early)
}

// available returns the valid configurations whose compiler is installed.
func available(t *constraints.Table, gccgo bool) logic.BDD {
	if gccgo {
		return t.Valid
	}
	return t.Logic.And(t.Valid, t.Logic.Var("gc"))
}

// conditions returns what has to hold for each file: its PC, and that its package is not
// known to fail. Those that are impossible under valid are left out, and so are
// duplicates. They are in the order of files.
func conditions(t *constraints.Table, files []constraints.Presence, valid logic.BDD, failed map[string]logic.BDD) []logic.BDD {
	m := t.Logic
	var conditions []logic.BDD
	seen := map[logic.BDD]bool{}
	for _, f := range files {
		condition := f.PC
		if known, ok := failed[f.Package]; ok {
			condition = m.And(condition, m.Not(known))
		}
		if !seen[condition] && m.Satisfiable(m.And(valid, condition)) {
			conditions = append(conditions, condition)
		}
		seen[condition] = true
	}
	return conditions
}

// platforms returns what to prefer, in this order, to get the platform that is easiest to
// build.
func platforms(m *logic.Manager) []logic.BDD {
	return m.Vars("linux", "darwin", "amd64") // darwin rather than ios
}

// greedy computes samples under valid until each condition in open holds in one of them.
// Each has to be possible under valid. The choices in early are made after the first one of
// a sample and before the others, as far as they are possible.
func greedy(t *constraints.Table, files []constraints.Presence, open []logic.BDD, valid logic.BDD, early []logic.BDD) ([]Sample, error) {
	m := t.Logic
	var samples []Sample
	for len(open) > 0 {
		sample := valid // Formula for the current sample
		// Add tries to include another condition and keeps it only if a valid configuration still exists
		add := func(f logic.BDD) bool {
			both := m.And(sample, f)
			if !m.Satisfiable(both) {
				return false
			}
			sample = both
			return true
		}
		add(open[0]) // always possible
		for _, choice := range early {
			add(choice)
		}
		var rest []logic.BDD
		for _, condition := range open {
			if !add(condition) {
				rest = append(rest, condition)
			}
		}
		open = rest
		for _, choice := range platforms(m) { // if the files leave one
			add(choice)
		}

		config, _ := m.Model(sample)
		vector, err := t.Vector(config)
		if err != nil {
			return nil, err
		}
		s := Sample{Vector: vector, Config: config}
		for _, f := range files {
			// Not with the BDD, to check the result independently.
			if t.Registry.Eval(f.Constraint(), config) {
				s.Files = append(s.Files, f)
			}
		}
		samples = append(samples, s)
	}
	return samples, nil
}

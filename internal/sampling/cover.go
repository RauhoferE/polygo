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
	Uncovered []constraints.Presence // the others, which are only dead files
}

// Cover computes samples such that every one of files that is not dead is built in at
// least one of them. The set is small, but not always the smallest possible. There is
// always one sample, as a program without conditional files has to be built, too.
//
// It is greedy: a sample starts with the first file that is not covered yet and takes in
// every further one that is compatible with those it already has. Only gccgo and the tag
// ignore are kept apart from files that do not need them. The result depends only
// on the table and the order of files.
//
// A file counts as built if its presence condition holds. The package it is in can still
// be one that this configuration does not import.
func Cover(t *constraints.Table, files []constraints.Presence) (Coverage, error) {
	m := t.Logic
	open := conditions(t, files, t.Valid)
	if len(open) == 0 {
		open = []logic.BDD{m.True()}
	}
	// Decided early, so that only the files that need gccgo or ignore get a sample with
	// it. By convention, files with ignore are not made to be built with the others.
	early := []logic.BDD{m.Var("gc")}
	if slices.Contains(t.UserTags(), "ignore") {
		early = append(early, m.Not(m.Var("ignore")))
	}
	samples, err := greedy(t, files, open, t.Valid, early)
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

// Retry computes samples for a second attempt at files that could not be loaded in any of
// the samples in done. As those combine as many files as possible, a file can end up in a
// sample that fails because of what another file needs.
//
// The new samples are as plain as possible: beyond what the first file of a sample needs,
// they have no user tags, no cgo and the platform linux/amd64. This takes more samples
// than Cover for the same files. The tag ignore is never set, as the standard library
// cannot be built with it, and gccgo is only used if the parameter says that it is
// available. Files that need one of them anyway are left out, and so are samples that are
// already in done.
func Retry(t *constraints.Table, files []constraints.Presence, done []Sample, gccgo bool) ([]Sample, error) {
	m := t.Logic
	valid := t.Valid
	if !gccgo {
		valid = m.And(valid, m.Var("gc"))
	}
	early := []logic.BDD{m.Var("gc")}
	for _, tag := range t.UserTags() {
		if tag == "ignore" {
			valid = m.And(valid, m.Not(m.Var(tag)))
		}
		early = append(early, m.Not(m.Var(tag)))
	}
	early = append(early, m.Not(m.Var("cgo")))
	early = append(early, platforms(m)...)
	samples, err := greedy(t, files, conditions(t, files, valid), valid, early)
	return slices.DeleteFunc(samples, func(s Sample) bool {
		return slices.ContainsFunc(done, func(d Sample) bool { return slices.Equal(d.Config, s.Config) })
	}), err
}

// conditions returns the PCs of the files that can be built under valid, without
// duplicates and in the order of files.
func conditions(t *constraints.Table, files []constraints.Presence, valid logic.BDD) []logic.BDD {
	var pcs []logic.BDD
	seen := map[logic.BDD]bool{}
	for _, f := range files {
		if !seen[f.PC] && t.Logic.Satisfiable(t.Logic.And(valid, f.PC)) {
			pcs = append(pcs, f.PC)
		}
		seen[f.PC] = true
	}
	return pcs
}

// platforms returns what to prefer, in this order, to get the platform that is easiest to
// build.
func platforms(m *logic.Manager) []logic.BDD {
	return m.Vars("linux", "darwin", "amd64") // darwin rather than ios
}

// greedy computes samples under valid until each of the PCs in open holds in one of them.
// Each has to be possible under valid. The choices in early are made after the first PC of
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
		add(open[0]) // always possible, as the file is not dead
		for _, choice := range early {
			add(choice)
		}
		var rest []logic.BDD
		for _, pc := range open {
			if !add(pc) {
				rest = append(rest, pc)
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

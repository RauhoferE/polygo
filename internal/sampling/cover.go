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
	var open []logic.BDD // PCs to cover, without duplicates, in the order of files
	seen := map[logic.BDD]bool{}
	for _, f := range files {
		if !seen[f.PC] && f.Status != constraints.Dead {
			open = append(open, f.PC)
		}
		seen[f.PC] = true
	}

	m := t.Logic
	var c Coverage
	covered := make([]bool, len(files))
	for len(open) > 0 || len(c.Samples) == 0 {
		sample := t.Valid // Formula for the current sample
		// Add tries to inlcude another condition and keeps it only if a valid configuration still exists
		add := func(f logic.BDD) bool {
			both := m.And(sample, f)
			if !m.Satisfiable(both) {
				return false
			}
			sample = both
			return true
		}
		if len(open) > 0 {
			add(open[0]) // always possible, as the file is not dead
		}
		// Decided early, so that only the files that need gccgo or ignore get a sample with
		// it. By convention, files with ignore are not made to be built with the others.
		add(m.Var("gc"))
		if slices.Contains(t.UserTags(), "ignore") {
			add(m.Not(m.Var("ignore")))
		}
		var rest []logic.BDD
		for _, pc := range open {
			if !add(pc) {
				rest = append(rest, pc)
			}
		}
		open = rest
		// If the files leave a choice, use the platform that is easiest to build.
		add(m.Var("linux"))
		add(m.Var("darwin")) // rather than ios
		add(m.Var("amd64"))

		config, _ := m.Model(sample)
		vector, err := t.Vector(config)
		if err != nil {
			return Coverage{}, err
		}
		s := Sample{Vector: vector, Config: config}
		for i, f := range files {
			// Not with the BDD, to check the result independently.
			if t.Registry.Eval(f.Constraint(), config) {
				s.Files = append(s.Files, f)
				covered[i] = true
			}
		}
		c.Samples = append(c.Samples, s)
	}
	for i, f := range files {
		if covered[i] {
			c.Covered++
		} else {
			c.Uncovered = append(c.Uncovered, f)
		}
	}
	return c, nil
}

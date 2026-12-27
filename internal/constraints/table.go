package constraints

import (
	"fmt"
	"go/build/constraint"
	"maps"
	"slices"

	"github.com/RauhoferE/polygo/internal/logic"
)

// Status says in which of the valid configurations a file is built.
type Status int

const (
	Conditional   Status = iota // in some
	Unconditional               // in all
	Dead                        // in none
	Mixed                       // only together with files of another package, which is an error
)

// Presence is a file with its presence condition: the formula that holds in exactly
// the configurations in which the file is built.
type Presence struct {
	File
	PC     logic.BDD
	Status Status
}

// Table is the output of the component: the presence conditions of all files, and
// the variables they are about.
type Table struct {
	Registry *logic.Registry
	Logic    *logic.Manager // PCs can only be combined with BDDs of this manager
	Files    []Presence     // in the order of Extract
	Valid    logic.BDD      // Φ, the valid configurations; set it with Restrict
}

// NewTable computes the presence conditions of files.
//
// There is a variable for every GOOS and GOARCH value Go knows, also those without a
// supported port, for cgo, for every tag the toolchain can set, and for every other
// tag in the files. The PCs do not relate them to each other: that only one GOOS is
// set, for example, is not part of a PC but of [Toolchain].
//
// Until Restrict is called, all configurations count as valid.
func NewTable(files []File) (*Table, error) {
	exprs := make([]constraint.Expr, len(files))
	for i, f := range files {
		exprs[i] = f.Constraint()
	}
	tags := append(logic.Tags(exprs...), toolchainTags()...)
	reg, err := logic.NewRegistry(slices.Collect(maps.Keys(knownOS)), slices.Collect(maps.Keys(knownArch)), tags)
	if err != nil {
		return nil, err
	}
	m, err := logic.NewManager(reg)
	if err != nil {
		return nil, err
	}
	t := &Table{Registry: reg, Logic: m, Files: make([]Presence, len(files))}
	for i, f := range files {
		pc, err := m.Expr(exprs[i])
		if err != nil {
			return nil, fmt.Errorf("%s/%s: %w", f.Module, f.Path, err)
		}
		t.Files[i] = Presence{File: f, PC: pc}
	}
	// Set it to true since we don't know the toolchain yet
	t.Restrict(m.True())
	return t, nil
}

// Restrict sets Φ, the condition of the valid configurations, and the status of all
// files under it. A file is dead if Φ ∧ PC is unsatisfiable, and unconditional if
// Φ ∧ ¬PC is.
//
// It is mixed if every configuration that builds it also builds files with different
// package names in its directory, which the go command rejects. Typical are generators
// in package main, with the constraint ignore, next to a library. Files of the library
// that need ignore, too, are then also mixed. If the directory cannot be built in any
// configuration, its files keep their status, so that this is reported as a failure.
func (t *Table) Restrict(valid logic.BDD) {
	t.Valid = valid
	known := map[logic.BDD]Status{} // many files have the same PC
	for i := range t.Files {
		f := &t.Files[i]
		status, ok := known[f.PC]
		if !ok {
			switch {
			case !t.possible(f.PC):
				status = Dead
			case !t.possible(t.Logic.Not(f.PC)):
				status = Unconditional
			}
			known[f.PC] = status
		}
		f.Status = status
	}
	t.markMixed()
}

func (t *Table) markMixed() {
	m := t.Logic
	names := map[string]map[string]logic.BDD{} // package path → package name → where such a file is built
	for _, f := range t.Files {
		if names[f.Package] == nil {
			names[f.Package] = map[string]logic.BDD{}
		}
		names[f.Package][f.Name] = m.Or(names[f.Package][f.Name], f.PC) // the zero value is False
	}
	single := map[string]logic.BDD{} // package path → where exactly one name is built
	for path, built := range names {
		if len(built) > 1 {
			single[path] = m.ExactlyOne(slices.Collect(maps.Values(built))...)
		}
	}
	for i := range t.Files {
		f := &t.Files[i]
		ok, several := single[f.Package]
		if several && f.Status != Dead && t.possible(ok) && !t.possible(m.And(f.PC, ok)) {
			f.Status = Mixed
		}
	}
}

// possible reports whether f holds in any valid configuration.
func (t *Table) possible(f logic.BDD) bool {
	return t.Logic.Satisfiable(t.Logic.And(t.Valid, f))
}

// With returns the files with this status, in order.
func (t *Table) With(status Status) []Presence {
	var files []Presence
	for _, f := range t.Files {
		if f.Status == status {
			files = append(files, f)
		}
	}
	return files
}

// UserTags returns the tags in the files that are only set with -tags, sorted.
func (t *Table) UserTags() []string {
	return slices.DeleteFunc(t.Registry.Tags(), func(tag string) bool { return KindOf(tag) != UserTag })
}

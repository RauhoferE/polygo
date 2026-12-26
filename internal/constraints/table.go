package constraints

import (
	"fmt"
	"go/build/constraint"
	"maps"
	"slices"

	"github.com/RauhoferE/polygo/internal/logic"
)

// Presence is a file with its presence condition: the formula that holds in exactly
// the configurations in which the file is built.
type Presence struct {
	File
	PC logic.BDD
	// Unconditional means that PC is true by itself. A file without it can still be
	// in every valid configuration, e.g. with the constraint go1.1, see [Toolchain].
	Unconditional bool
}

// Table is the output of the component: the presence conditions of all files, and
// the variables they are about.
type Table struct {
	Registry *logic.Registry
	Logic    *logic.Manager // PCs can only be combined with BDDs of this manager
	Files    []Presence     // in the order of Extract
}

// NewTable computes the presence conditions of files.
//
// There is a variable for every GOOS and GOARCH value Go knows, also those without a
// supported port, for cgo, for every tag the toolchain can set, and for every other
// tag in the files. The PCs do not relate them to each other: that only one GOOS is
// set, for example, is not part of a PC but of [Toolchain].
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
		t.Files[i] = Presence{File: f, PC: pc, Unconditional: pc == m.True()}
	}
	return t, nil
}

// UserTags returns the tags in the files that are only set with -tags, sorted.
func (t *Table) UserTags() []string {
	return slices.DeleteFunc(t.Registry.Tags(), func(tag string) bool { return KindOf(tag) != UserTag })
}

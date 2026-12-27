package callgraph

import (
	"errors"
	"path/filepath"
	"slices"

	"github.com/RauhoferE/polygo/internal/constraints"
	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

// Tracker records in which samples each file was loaded successfully.
type Tracker struct {
	registry *logic.Registry
	files    []trackedFile
	samples  int
}

type trackedFile struct {
	constraints.Presence
	name    string // absolute
	loaded  []int  // samples
	reasons []model.LoadFailure
}

// NewTracker returns a tracker for these files of a table.
func NewTracker(t *constraints.Table, mods []model.Module, files []constraints.Presence) *Tracker {
	dirs := map[string]string{}
	for _, m := range mods {
		dirs[m.Path] = m.Dir
	}
	tr := &Tracker{registry: t.Registry}
	for _, f := range files {
		name := filepath.Join(dirs[f.Module], filepath.FromSlash(f.Path))
		tr.files = append(tr.files, trackedFile{Presence: f, name: name})
	}
	return tr
}

// Conditional returns the absolute names of the files that only some of the valid
// configurations build.
func (tr *Tracker) Conditional() map[string]bool {
	names := map[string]bool{}
	for _, f := range tr.files {
		if f.Status == constraints.Conditional {
			names[f.name] = true
		}
	}
	return names
}

// Packages returns the paths of the packages that have files in a configuration, sorted.
// These are the ones to load.
func (tr *Tracker) Packages(config logic.Model) []string {
	var paths []string
	for _, f := range tr.files {
		if tr.registry.Eval(f.Constraint(), config) {
			paths = append(paths, f.Package)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// Add records the result of Load for the next sample. If err is not nil, nothing was
// loaded, which is the reason for all files of the sample.
func (tr *Tracker) Add(config logic.Model, l *Loaded, err error) {
	missing := model.LoadFailure{Kind: model.FailureOther, Message: "the go command did not load the file"}
	if err != nil {
		l = &Loaded{}
		missing.Message = err.Error()
		if errors.Is(err, ErrNoGccgo) {
			missing.Kind = model.FailureCompiler
		}
	}
	loaded := map[string]bool{}
	for _, p := range l.Packages {
		for _, name := range p.GoFiles { // before cgo replaced any
			loaded[name] = true
		}
	}
	failures := map[string]model.LoadFailure{}
	for _, f := range l.Failures {
		failures[f.Package] = f
	}
	for i := range tr.files {
		f := &tr.files[i]
		switch {
		case loaded[f.name]:
			f.loaded = append(f.loaded, tr.samples)
		case tr.registry.Eval(f.Constraint(), config):
			reason, ok := failures[f.Package]
			if !ok {
				reason = missing
				reason.Package = f.Package
			}
			if !slices.Contains(f.reasons, reason) {
				f.reasons = append(f.reasons, reason)
			}
		}
	}
	tr.samples++
}

// LoadedIn returns the numbers of the samples, from 0, in which a file was loaded
// successfully.
func (tr *Tracker) LoadedIn(module, path string) []int {
	for _, f := range tr.files {
		if f.Module == module && f.Path == path {
			return f.loaded
		}
	}
	return nil
}

// Open returns the files that no sample loaded successfully so far, in order.
func (tr *Tracker) Open() []constraints.Presence {
	var files []constraints.Presence
	for _, f := range tr.files {
		if len(f.loaded) == 0 {
			files = append(files, f.Presence)
		}
	}
	return files
}

// NotAnalysed returns the files that no sample loaded successfully, in order, with the
// reasons. There is no reason if no sample has the file.
func (tr *Tracker) NotAnalysed() []model.NotAnalysed {
	var files []model.NotAnalysed
	for _, f := range tr.files {
		if len(f.loaded) == 0 {
			files = append(files, model.NotAnalysed{Module: f.Module, Path: f.Path, Reasons: f.reasons})
		}
	}
	return files
}

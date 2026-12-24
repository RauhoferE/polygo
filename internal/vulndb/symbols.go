package vulndb

import (
	"context"
	"fmt"

	"golang.org/x/mod/semver"

	"github.com/RauhoferE/polygo/internal/model"
)

// AddSymbols adds the vulnerable symbols of the finding's module version to
// every result that has no class yet. Results that cannot be analysed further
// get their final class:
//
//   - NotAffected if no entry's version ranges contain the reported version.
//   - NoData if an entry does not have complete symbol data, i.e. it lists no
//     packages, or at least one package without symbols. The symbols that are
//     known and the packages without symbols are still recorded.
//
// If a result has several entries, those that do not contain the version are
// ignored.
func AddSymbols(ctx context.Context, src Source, results []model.Result) error {
	for i := range results {
		if results[i].Class != model.ClassUnknown {
			continue
		}
		if err := addSymbols(ctx, src, &results[i]); err != nil {
			return fmt.Errorf("symbols for %s: %w", results[i].Finding.ReportedID, err)
		}
	}
	return nil
}

func addSymbols(ctx context.Context, src Source, r *model.Result) error {
	affected, complete := false, true
	// Entries can have several blocks for a module, which may repeat symbols.
	seen := map[string]bool{}
	isNew := func(v any) bool {
		key := fmt.Sprintf("%#v", v)
		defer func() { seen[key] = true }()
		return !seen[key]
	}
	for _, id := range r.GoIDs {
		e, err := src.Entry(ctx, id)
		if err != nil {
			return err
		}
		for _, a := range e.Affected {
			if a.Module.Path != r.Finding.Module || !inRanges(a.Ranges, r.Finding.Version) {
				continue
			}
			affected = true
			if len(a.EcosystemSpecific.Packages) == 0 {
				complete = false
			}
			for _, p := range a.EcosystemSpecific.Packages {
				if len(p.Symbols) == 0 {
					complete = false
					if vp := (model.VulnPackage{GoID: id, Path: p.Path}); isNew(vp) {
						r.PackagesWithoutSymbols = append(r.PackagesWithoutSymbols, vp)
					}
				}
				for _, sym := range p.Symbols {
					vs := model.VulnSymbol{GoID: id, Package: p.Path, Symbol: sym, GOOS: p.GOOS, GOARCH: p.GOARCH}
					if isNew(vs) {
						r.Symbols = append(r.Symbols, vs)
					}
				}
			}
		}
	}
	switch {
	case !affected:
		r.Class = model.NotAffected
	case !complete:
		r.Class = model.NoData
	}
	return nil
}

// inRanges reports whether version (with leading "v") is in one of the SEMVER
// ranges. As in govulncheck, all versions are affected if there are none. This
// also holds if version is not a semantic version, since we then cannot tell.
func inRanges(ranges []Range, version string) bool {
	if !semver.IsValid(version) {
		return true
	}
	found := false
	for _, r := range ranges {
		if r.Type != "SEMVER" {
			continue
		}
		found = true
		if r.contains(version) {
			return true
		}
	}
	return !found
}

// contains reports whether version is in r, which must be a SEMVER range. The
// last event up to and including version decides; the order of the events is
// not relied on.
func (r Range) contains(version string) bool {
	if len(r.Events) == 0 {
		return true
	}
	affected, last := false, ""
	for _, e := range r.Events {
		v := "v" + e.Introduced + e.Fixed // only one is set
		if e.Introduced == "0" {
			v = "" // sorts before every version
		}
		if semver.Compare(v, version) <= 0 && semver.Compare(v, last) >= 0 {
			affected, last = e.Introduced != "", v
		}
	}
	return affected
}

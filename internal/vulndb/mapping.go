package vulndb

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/RauhoferE/polygo/internal/model"
)

// MapFindings maps the advisory IDs (CVE, GHSA, GO) of the findings to entries
// of the Go vulnerability database that list the finding's module. Entries that
// have been withdrawn are ignored, as in govulncheck.
//
// It returns one result per issue, in the order of findings. Findings of the
// same scanner for the same module version that map to the same entries, usually
// a CVE and its GHSA, are one issue; the IDs of all but the first are in
// AlsoReportedAs.
//
// Findings without a matching entry have the final class NoGoVuln and must be
// skipped by later phases. All others have the class ClassUnknown.
//
// Issues in the standard library or the go command are out of scope. They are
// not in the results, only their number is returned as stdlib. An issue counts
// as such if the scanner reports it for the standard library, or if all entries
// for its ID affect nothing else.
func MapFindings(ctx context.Context, src Source, findings []model.Finding) (results []model.Result, stdlib int, err error) {
	vulns, err := src.Vulns(ctx)
	if err != nil {
		return nil, 0, err
	}
	index := newAliasIndex(vulns)

	seen := map[string]int{} // issue to index in results, -1 if excluded
	for _, f := range findings {
		var ids, stdlibIDs []string
		for _, id := range index[f.ReportedID] {
			e, err := src.Entry(ctx, id)
			if err != nil {
				return nil, 0, fmt.Errorf("map %s: %w", f.ReportedID, err)
			}
			switch {
			case e.Withdrawn != nil:
			case e.affects(f.Module):
				ids = append(ids, id)
			case e.onlyStdlib():
				stdlibIDs = append(stdlibIDs, id)
			}
		}
		excluded := model.IsStdlib(f.Module)
		if len(ids) == 0 && len(stdlibIDs) > 0 {
			excluded = true
			ids = stdlibIDs
		}

		if len(ids) > 0 {
			issue := strings.Join(append([]string{f.Scanner, f.Module, f.Version}, ids...), " ")
			if i, ok := seen[issue]; ok {
				if i >= 0 {
					results[i].AlsoReportedAs = append(results[i].AlsoReportedAs, f.ReportedID)
				}
				continue
			}
			seen[issue] = len(results)
			if excluded {
				seen[issue] = -1
			}
		}
		switch {
		case excluded:
			stdlib++
		case len(ids) == 0:
			results = append(results, model.Result{Finding: f, Class: model.NoGoVuln})
		default:
			results = append(results, model.Result{Finding: f, GoIDs: ids})
		}
	}
	return results, stdlib, nil
}

// aliasIndex maps advisory IDs to the sorted IDs of the Go entries for them. A
// Go ID maps to itself.
type aliasIndex map[string][]string

func newAliasIndex(vulns []VulnAliases) aliasIndex {
	index := aliasIndex{}
	for _, v := range vulns {
		index[v.ID] = append(index[v.ID], v.ID)
		for _, a := range v.Aliases {
			index[a] = append(index[a], v.ID)
		}
	}
	for id, goIDs := range index {
		slices.Sort(goIDs)
		index[id] = slices.Compact(goIDs) // some entries list an alias twice
	}
	return index
}

// affects reports whether e lists the module, in whatever version.
func (e *Entry) affects(module string) bool {
	return slices.ContainsFunc(e.Affected, func(a Affected) bool { return a.Module.Path == module })
}

// onlyStdlib reports whether e affects only the standard library or go command.
func (e *Entry) onlyStdlib() bool {
	return len(e.Affected) > 0 &&
		!slices.ContainsFunc(e.Affected, func(a Affected) bool { return !model.IsStdlib(a.Module.Path) })
}

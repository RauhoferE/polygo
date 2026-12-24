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
func MapFindings(ctx context.Context, src Source, findings []model.Finding) ([]model.Result, error) {
	vulns, err := src.Vulns(ctx)
	if err != nil {
		return nil, err
	}
	index := newAliasIndex(vulns)
	entries := map[string]*Entry{} // the same entry often affects several findings

	var results []model.Result
	seen := map[string]int{} // issue to index in results
	for _, f := range findings {
		var ids []string
		for _, id := range index[f.ReportedID] {
			e := entries[id]
			if e == nil {
				if e, err = src.Entry(ctx, id); err != nil {
					return nil, fmt.Errorf("map %s: %w", f.ReportedID, err)
				}
				entries[id] = e
			}
			if e.Withdrawn == nil && e.affects(f.Module) {
				ids = append(ids, id)
			}
		}
		if len(ids) == 0 {
			results = append(results, model.Result{Finding: f, Class: model.NoGoVuln})
			continue
		}
		issue := strings.Join(append([]string{f.Scanner, f.Module, f.Version}, ids...), " ")
		if i, ok := seen[issue]; ok {
			results[i].AlsoReportedAs = append(results[i].AlsoReportedAs, f.ReportedID)
			continue
		}
		seen[issue] = len(results)
		results = append(results, model.Result{Finding: f, GoIDs: ids})
	}
	return results, nil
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

package vulndb

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/RauhoferE/polygo/internal/model"
)

func finding(id, module string) model.Finding {
	return model.Finding{ReportedID: id, Module: module, Version: "v0.1.0", Scanner: "trivy"}
}

func mapped(f model.Finding, goIDs ...string) model.Result {
	return model.Result{Finding: f, GoIDs: goIDs}
}

func unmapped(f model.Finding) model.Result {
	return model.Result{Finding: f, Class: model.NoGoVuln}
}

func checkMapping(t *testing.T, src Source, findings []model.Finding, want ...model.Result) {
	t.Helper()
	got, err := MapFindings(t.Context(), src, findings)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
}

func TestMapFindings(t *testing.T) {
	const net, text = "golang.org/x/net", "golang.org/x/text"
	tests := []struct {
		name    string
		finding model.Finding
		goIDs   []string // nil for no Go vulnerability
	}{
		{"CVE", finding("CVE-2023-39325", net), []string{"GO-2023-2102"}},
		{"GHSA", finding("GHSA-4374-p667-p6c8", net), []string{"GO-2023-2102"}},
		{"GO ID", finding("GO-2023-2102", net), []string{"GO-2023-2102"}},
		{"second module of the entry", finding("CVE-2023-39325", "stdlib"), []string{"GO-2023-2102"}},
		{"unknown CVE", finding("CVE-1999-0001", net), nil},
		{"unknown GO ID", finding("GO-1999-0001", net), nil},
		{"empty ID", finding("", net), nil},
		{"CVE of another module", finding("CVE-2023-39325", text), nil},
		{"GO ID of another module", finding("GO-2023-2102", text), nil},
		{"module with the same prefix", finding("CVE-2023-39325", net+"/http2"), nil},
	}
	for backend, src := range sources(t) {
		for _, tt := range tests {
			t.Run(backend+"/"+tt.name, func(t *testing.T) {
				want := unmapped(tt.finding)
				if tt.goIDs != nil {
					want = mapped(tt.finding, tt.goIDs...)
				}
				checkMapping(t, src, []model.Finding{tt.finding}, want)
			})
		}
	}
}

func TestMapFindingsMergesSameIssue(t *testing.T) {
	src := sources(t)["dir"]
	const net = "golang.org/x/net"
	cve, ghsa, goID := finding("CVE-2023-39325", net), finding("GHSA-4374-p667-p6c8", net), finding("GO-2023-2102", net)
	std := finding("CVE-2023-39325", "stdlib")
	otherVersion := ghsa
	otherVersion.Version = "v0.2.0"
	otherScanner := ghsa
	otherScanner.Scanner = "grype"
	unknown1, unknown2 := finding("CVE-1999-0001", net), finding("CVE-1999-0002", net)

	merged := mapped(cve, "GO-2023-2102")
	merged.AlsoReportedAs = []string{"GHSA-4374-p667-p6c8", "GO-2023-2102"}
	checkMapping(t, src,
		[]model.Finding{cve, unknown1, std, ghsa, otherVersion, otherScanner, unknown2, goID},
		merged,
		unmapped(unknown1),
		mapped(std, "GO-2023-2102"),
		mapped(otherVersion, "GO-2023-2102"),
		mapped(otherScanner, "GO-2023-2102"),
		unmapped(unknown2),
	)
}

// entrySnapshot returns a database with the given entries.
func entrySnapshot(t *testing.T, entries ...string) Source {
	t.Helper()
	files := map[string]string{}
	var index []json.RawMessage
	for _, e := range entries {
		var id struct{ ID string }
		if err := json.Unmarshal([]byte(e), &id); err != nil {
			t.Fatal(err)
		}
		files["ID/"+id.ID+".json"] = e
		index = append(index, json.RawMessage(e)) // has the fields of an index entry
	}
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	files["index/vulns.json"] = string(data)
	return snapshot(t, files)
}

func TestMapFindingsOneToMany(t *testing.T) {
	src := entrySnapshot(t,
		// Not in ID order; the first one lists its alias twice, as some real entries do.
		`{"id": "GO-2024-0002", "aliases": ["CVE-1", "CVE-1"], "affected": [{"package": {"name": "example.com/a"}}]}`,
		`{"id": "GO-2024-0001", "aliases": ["CVE-1", "GHSA-1"], "affected": [{"package": {"name": "example.com/a"}}]}`,
		`{"id": "GO-2024-0003", "aliases": ["CVE-1"], "affected": [{"package": {"name": "example.com/b"}}]}`,
	)
	cve, ghsa, b := finding("CVE-1", "example.com/a"), finding("GHSA-1", "example.com/a"), finding("CVE-1", "example.com/b")
	checkMapping(t, src, []model.Finding{cve, ghsa, b},
		mapped(cve, "GO-2024-0001", "GO-2024-0002"),
		mapped(ghsa, "GO-2024-0001"), // covers less than the CVE, so not the same issue
		mapped(b, "GO-2024-0003"),
	)
}

func TestMapFindingsIgnoresWithdrawn(t *testing.T) {
	src := entrySnapshot(t,
		`{"id": "GO-2024-0001", "aliases": ["CVE-1"], "withdrawn": "2024-06-01T00:00:00Z", "affected": [{"package": {"name": "example.com/a"}}]}`,
		`{"id": "GO-2024-0002", "aliases": ["CVE-1"], "affected": [{"package": {"name": "example.com/a"}}]}`,
	)
	cve, goID := finding("CVE-1", "example.com/a"), finding("GO-2024-0001", "example.com/a")
	checkMapping(t, src, []model.Finding{cve, goID}, mapped(cve, "GO-2024-0002"), unmapped(goID))
}

// Database problems must not turn findings into "no Go vulnerability".
func TestMapFindingsDatabaseErrors(t *testing.T) {
	findings := []model.Finding{finding("CVE-1", "example.com/a")}
	for name, files := range map[string]map[string]string{
		"no index":      {},
		"missing entry": {"index/vulns.json": `[{"id": "GO-2024-0001", "aliases": ["CVE-1"]}]`},
	} {
		if got, err := MapFindings(t.Context(), snapshot(t, files), findings); err == nil {
			t.Errorf("%s: got %+v and no error", name, got)
		}
	}
}

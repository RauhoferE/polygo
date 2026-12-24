package vulndb

import (
	"reflect"
	"testing"

	"github.com/RauhoferE/polygo/internal/model"
)

func result(module, version string, goIDs ...string) model.Result {
	return model.Result{
		Finding: model.Finding{ReportedID: "CVE-1", Module: module, Version: version, Scanner: "trivy"},
		GoIDs:   goIDs,
	}
}

// addSymbolsTo runs AddSymbols on a single result.
func addSymbolsTo(t *testing.T, src Source, r model.Result) model.Result {
	t.Helper()
	rs := []model.Result{r}
	if err := AddSymbols(t.Context(), src, rs); err != nil {
		t.Fatal(err)
	}
	return rs[0]
}

func TestAddSymbolsRealEntries(t *testing.T) {
	const net = "golang.org/x/net"
	for backend, src := range sources(t) {
		got := addSymbolsTo(t, src, result(net, "v0.16.0", "GO-2023-2102"))
		want := result(net, "v0.16.0", "GO-2023-2102")
		// Functions and methods of x/net only, although the entry also lists stdlib.
		for _, sym := range []string{
			"Server.ServeConn", "serverConn.processHeaders", "serverConn.runHandler",
			"serverConn.serve", "serverConn.upgradeRequest",
		} {
			want.Symbols = append(want.Symbols, model.VulnSymbol{GoID: "GO-2023-2102", Package: net + "/http2", Symbol: sym})
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", backend, got, want)
		}

		got = addSymbolsTo(t, src, result(net, "v0.17.0", "GO-2023-2102"))
		want = result(net, "v0.17.0", "GO-2023-2102")
		want.Class = model.NotAffected
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: fixed version:\n got %+v\nwant %+v", backend, got, want)
		}
	}
}

func TestAddSymbols(t *testing.T) {
	const ranges = `"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.5.0"}]}]`
	entry := func(affected string) string {
		return `{"id": "GO-2024-0001", "affected": [` + affected + `]}`
	}
	block := func(specific string) string {
		return `{"package": {"name": "example.com/a"}, ` + ranges + `, "ecosystem_specific": ` + specific + `}`
	}
	sym := func(pkg, name string) model.VulnSymbol {
		return model.VulnSymbol{GoID: "GO-2024-0001", Package: pkg, Symbol: name}
	}
	pkg := func(path string) model.VulnPackage {
		return model.VulnPackage{GoID: "GO-2024-0001", Path: path}
	}
	windows := sym("a/w", "F")
	windows.GOOS = []string{"windows"}
	windows.GOARCH = []string{"amd64", "arm64"}

	tests := []struct {
		name    string
		entry   string
		class   model.Class
		symbols []model.VulnSymbol
		without []model.VulnPackage
	}{
		{
			name: "several packages, functions and methods",
			entry: entry(block(`{"imports": [
				{"path": "a/x", "symbols": ["Func", "Type.Method"]},
				{"path": "a/y", "symbols": ["Func"]}]}`)),
			symbols: []model.VulnSymbol{sym("a/x", "Func"), sym("a/x", "Type.Method"), sym("a/y", "Func")},
		},
		{
			name:    "platforms",
			entry:   entry(block(`{"imports": [{"path": "a/w", "goos": ["windows"], "goarch": ["amd64", "arm64"], "symbols": ["F"]}]}`)),
			symbols: []model.VulnSymbol{windows},
		},
		{
			name:  "no imports",
			entry: entry(block(`{}`)),
			class: model.NoData,
		},
		{
			name:    "import without symbols",
			entry:   entry(block(`{"imports": [{"path": "a/x"}, {"path": "a/y", "symbols": []}]}`)),
			class:   model.NoData,
			without: []model.VulnPackage{pkg("a/x"), pkg("a/y")},
		},
		{
			name:    "mixed",
			entry:   entry(block(`{"imports": [{"path": "a/x", "symbols": ["F"]}, {"path": "a/y"}]}`)),
			class:   model.NoData,
			symbols: []model.VulnSymbol{sym("a/x", "F")},
			without: []model.VulnPackage{pkg("a/y")},
		},
		{
			name: "missing data of another module is irrelevant",
			entry: entry(`{"package": {"name": "example.com/b"}}, ` +
				block(`{"imports": [{"path": "a/x", "symbols": ["F"]}]}`)),
			symbols: []model.VulnSymbol{sym("a/x", "F")},
		},
		{
			name: "several blocks for the module",
			entry: entry(block(`{"imports": [{"path": "a/x", "symbols": ["F", "G"]}]}`) + `, ` +
				block(`{"imports": [{"path": "a/x", "symbols": ["G", "H"]}]}`) + `,
				{"package": {"name": "example.com/a"},
				 "ranges": [{"type": "SEMVER", "events": [{"introduced": "2.0.0"}]}],
				 "ecosystem_specific": {"imports": [{"path": "a/later"}]}}`),
			symbols: []model.VulnSymbol{sym("a/x", "F"), sym("a/x", "G"), sym("a/x", "H")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := entrySnapshot(t, tt.entry)
			want := result("example.com/a", "v1.0.0", "GO-2024-0001")
			want.Class, want.Symbols, want.PackagesWithoutSymbols = tt.class, tt.symbols, tt.without
			if got := addSymbolsTo(t, src, result("example.com/a", "v1.0.0", "GO-2024-0001")); !reflect.DeepEqual(got, want) {
				t.Errorf("\n got %+v\nwant %+v", got, want)
			}

			// Outside the ranges, the symbol data does not matter.
			want = result("example.com/a", "v1.5.0", "GO-2024-0001")
			want.Class = model.NotAffected
			if got := addSymbolsTo(t, src, result("example.com/a", "v1.5.0", "GO-2024-0001")); !reflect.DeepEqual(got, want) {
				t.Errorf("fixed version:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestAddSymbolsSeveralEntries(t *testing.T) {
	src := entrySnapshot(t,
		`{"id": "GO-2024-0001", "affected": [{"package": {"name": "example.com/a"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.0"}]}]}]}`,
		`{"id": "GO-2024-0002", "affected": [{"package": {"name": "example.com/a"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
			"ecosystem_specific": {"imports": [{"path": "a/x", "symbols": ["F"]}]}}]}`,
	)
	want := result("example.com/a", "v1.0.0", "GO-2024-0001", "GO-2024-0002")
	want.Symbols = []model.VulnSymbol{{GoID: "GO-2024-0002", Package: "a/x", Symbol: "F"}}
	// The first entry has no data, but does not apply to this version.
	if got := addSymbolsTo(t, src, result("example.com/a", "v1.0.0", "GO-2024-0001", "GO-2024-0002")); !reflect.DeepEqual(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
	if got := addSymbolsTo(t, src, result("example.com/a", "v0.9.0", "GO-2024-0001", "GO-2024-0002")); got.Class != model.NoData {
		t.Errorf("both entries apply: got class %v, want NoData", got.Class)
	}
}

func TestAddSymbolsSkipsClassified(t *testing.T) {
	r := unmapped(finding("CVE-1", "example.com/a"))
	if got := addSymbolsTo(t, entrySnapshot(t), r); !reflect.DeepEqual(got, r) {
		t.Errorf("got %+v, want it unchanged", got)
	}
}

func TestInRanges(t *testing.T) {
	semverRange := func(events ...Event) []Range { return []Range{{Type: "SEMVER", Events: events}} }
	twoBranches := semverRange(Event{Introduced: "0"}, Event{Fixed: "1.2.5"}, Event{Introduced: "1.3.0-0"}, Event{Fixed: "1.3.4"})
	unsorted := semverRange(Event{Fixed: "1.3.4"}, Event{Introduced: "1.3.0-0"}, Event{Fixed: "1.2.5"}, Event{Introduced: "0"})
	noFix := semverRange(Event{Introduced: "1.0.0"})
	tests := []struct {
		name    string
		ranges  []Range
		version string
		want    bool
	}{
		{"before first fix", twoBranches, "v1.2.4", true},
		{"first fix", twoBranches, "v1.2.5", false},
		{"between the branches", twoBranches, "v1.2.9", false},
		{"pre-release of second branch", twoBranches, "v1.3.0-rc.1", true},
		{"second branch", twoBranches, "v1.3.3", true},
		{"second fix", twoBranches, "v1.3.4", false},
		{"pre-release of the fix", twoBranches, "v1.3.4-rc.1", true},
		{"numeric order", twoBranches, "v1.10.0", false},
		{"pseudo-version", twoBranches, "v0.0.0-20200101000000-abcdefabcdef", true},
		{"unsorted events, affected", unsorted, "v1.3.3", true},
		{"unsorted events, fixed", unsorted, "v1.2.9", false},
		{"before introduced", noFix, "v0.9.0", false},
		{"introduced", noFix, "v1.0.0", true},
		{"no fix", noFix, "v3.2.0+incompatible", true},
		{"no ranges", nil, "v1.0.0", true},
		{"no events", semverRange(), "v1.0.0", true},
		{"other range type only", []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "9"}}}}, "v1.0.0", true},
		{"second range", append(semverRange(Event{Introduced: "2.0.0"}), noFix...), "v1.0.0", true},
		{"unknown version", noFix, "", true},
	}
	for _, tt := range tests {
		if got := inRanges(tt.ranges, tt.version); got != tt.want {
			t.Errorf("%s: inRanges(%q) = %v, want %v", tt.name, tt.version, got, tt.want)
		}
	}
}

package vulndb

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// testdata/snapshot contains three unmodified entries of https://vuln.go.dev
// (CC BY 4.0, The Go Authors) and the index files reduced to these entries.
var fixtureIDs = []string{"GO-2022-1059", "GO-2023-2048", "GO-2023-2102"}

func open(t *testing.T, rawURL string) Source {
	t.Helper()
	s, err := Open(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// sources returns the fixture snapshot through both backends. The HTTP backend
// talks to a local server, so the tests are offline.
func sources(t *testing.T) map[string]Source {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("testdata", "snapshot"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.FileServer(http.Dir(dir)))
	t.Cleanup(srv.Close)
	return map[string]Source{
		"dir":  open(t, "file://"+filepath.ToSlash(dir)),
		"http": open(t, srv.URL+"/"),
	}
}

// snapshot writes files to a new snapshot directory and opens it.
func snapshot(t *testing.T, files map[string]string) Source {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return open(t, "file://"+filepath.ToSlash(dir))
}

func TestModified(t *testing.T) {
	want := time.Date(2026, 12, 16, 21, 59, 6, 0, time.UTC)
	for name, s := range sources(t) {
		if got, err := s.Modified(t.Context()); err != nil || !got.Equal(want) {
			t.Errorf("%s: got %v, %v, want %v", name, got, err, want)
		}
	}
}

func TestEntry(t *testing.T) {
	want := &Entry{
		ID:       "GO-2023-2102",
		Modified: time.Date(2024, 5, 20, 16, 3, 47, 0, time.UTC),
		Aliases:  []string{"CVE-2023-39325", "GHSA-4374-p667-p6c8"},
		Summary:  "HTTP/2 rapid reset can cause excessive work in net/http",
		Affected: []Affected{
			{
				Module: Module{Path: "stdlib", Ecosystem: "Go"},
				Ranges: []Range{{Type: "SEMVER", Events: []Event{
					{Introduced: "0"}, {Fixed: "1.20.10"}, {Introduced: "1.21.0-0"}, {Fixed: "1.21.3"},
				}}},
				EcosystemSpecific: EcosystemSpecific{Packages: []Package{{
					Path: "net/http",
					Symbols: []string{
						"ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS",
						"Server.ListenAndServe", "Server.ListenAndServeTLS", "Server.Serve", "Server.ServeTLS",
						"http2Server.ServeConn", "http2serverConn.processHeaders", "http2serverConn.runHandler",
						"http2serverConn.serve", "http2serverConn.upgradeRequest",
					},
				}}},
			},
			{
				Module: Module{Path: "golang.org/x/net", Ecosystem: "Go"},
				Ranges: []Range{{Type: "SEMVER", Events: []Event{{Introduced: "0"}, {Fixed: "0.17.0"}}}},
				EcosystemSpecific: EcosystemSpecific{Packages: []Package{{
					Path: "golang.org/x/net/http2",
					Symbols: []string{
						"Server.ServeConn", "serverConn.processHeaders", "serverConn.runHandler",
						"serverConn.serve", "serverConn.upgradeRequest",
					},
				}}},
			},
		},
	}
	for name, s := range sources(t) {
		got, err := s.Entry(t.Context(), want.ID)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}

		// This one only affects Windows.
		got, err = s.Entry(t.Context(), "GO-2023-2048")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if goos := got.Affected[0].EcosystemSpecific.Packages[0].GOOS; !reflect.DeepEqual(goos, []string{"windows"}) {
			t.Errorf("%s: got GOOS %v, want [windows]", name, goos)
		}
	}
}

func TestEntryRareFields(t *testing.T) {
	s := snapshot(t, map[string]string{"ID/GO-2024-0001.json": `{
		"id": "GO-2024-0001",
		"withdrawn": "2024-06-01T00:00:00Z",
		"affected": [{
			"package": {"name": "example.com/a", "ecosystem": "Go"},
			"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
			"ecosystem_specific": {
				"imports": [{"path": "example.com/a/b", "goarch": ["386", "arm"]}],
				"custom_ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2024.1"}]}]
			}}]}`})
	got, err := s.Entry(t.Context(), "GO-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if got.Withdrawn == nil || !got.Withdrawn.Equal(time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("got Withdrawn %v", got.Withdrawn)
	}
	want := EcosystemSpecific{
		Packages:     []Package{{Path: "example.com/a/b", GOARCH: []string{"386", "arm"}}},
		CustomRanges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "2024.1"}}}},
	}
	if !reflect.DeepEqual(got.Affected[0].EcosystemSpecific, want) {
		t.Errorf("got %+v, want %+v", got.Affected[0].EcosystemSpecific, want)
	}
}

func TestBackendsReturnTheSame(t *testing.T) {
	srcs := sources(t)
	compare := func(what string, get func(Source) (any, error)) {
		t.Helper()
		d, err := get(srcs["dir"])
		if err != nil {
			t.Fatalf("%s: dir: %v", what, err)
		}
		h, err := get(srcs["http"])
		if err != nil {
			t.Fatalf("%s: http: %v", what, err)
		}
		if !reflect.DeepEqual(d, h) {
			t.Errorf("%s differs:\n dir %+v\nhttp %+v", what, d, h)
		}
	}
	for _, id := range fixtureIDs {
		compare(id, func(s Source) (any, error) { return s.Entry(t.Context(), id) })
	}
	compare("modules", func(s Source) (any, error) { return s.Modules(t.Context()) })
	compare("vulns", func(s Source) (any, error) { return s.Vulns(t.Context()) })
}

func TestIndexes(t *testing.T) {
	for name, s := range sources(t) {
		mods, err := s.Modules(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		fixed := map[string]string{}
		for _, m := range mods {
			for _, v := range m.Vulns {
				fixed[m.Path+" "+v.ID] = v.Fixed
			}
		}
		wantFixed := map[string]string{
			"github.com/cyphar/filepath-securejoin GO-2023-2048": "0.2.4",
			"golang.org/x/net GO-2023-2102":                      "0.17.0",
			"golang.org/x/text GO-2022-1059":                     "0.3.8",
			"stdlib GO-2023-2102":                                "1.21.3",
		}
		if !reflect.DeepEqual(fixed, wantFixed) {
			t.Errorf("%s: got modules %v, want %v", name, fixed, wantFixed)
		}

		vulns, err := s.Vulns(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var ids []string
		for _, v := range vulns {
			ids = append(ids, v.ID)
			if len(v.Aliases) == 0 {
				t.Errorf("%s: %s has no aliases", name, v.ID)
			}
		}
		if !reflect.DeepEqual(ids, fixtureIDs) {
			t.Errorf("%s: got IDs %v, want %v", name, ids, fixtureIDs)
		}
	}
}

func TestEntryErrors(t *testing.T) {
	for name, s := range sources(t) {
		if _, err := s.Entry(t.Context(), "GO-2000-0001"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: unknown ID: got error %v, want ErrNotFound", name, err)
		}
		for _, id := range []string{"", "CVE-2023-39325", "../index/db", "GO-2023-2102/../GO-2023-2102"} {
			if _, err := s.Entry(t.Context(), id); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("%s: ID %q: got error %v, want an invalid ID error", name, id, err)
			}
		}
	}
}

// A broken database must not look like one without vulnerabilities.
func TestBrokenDatabase(t *testing.T) {
	broken := snapshot(t, map[string]string{
		"index/db.json":        `{}`,
		"index/vulns.json":     `[{`,
		"ID/GO-2024-0001.json": `{"id": "GO-2024-0002"}`,
	})
	if _, err := broken.Modified(t.Context()); err == nil {
		t.Error("db.json without modified: got no error")
	}
	if _, err := broken.Vulns(t.Context()); err == nil {
		t.Error("truncated vulns.json: got no error")
	}
	if _, err := broken.Entry(t.Context(), "GO-2024-0001"); err == nil {
		t.Error("entry with another ID: got no error")
	}
	if _, err := broken.Modules(t.Context()); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing modules.json: got error %v, want ErrNotFound", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if _, err := open(t, srv.URL).Entry(t.Context(), "GO-2023-2102"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("HTTP 503: got error %v, want one other than ErrNotFound", err)
	}
}

func TestOpenInvalid(t *testing.T) {
	for _, u := range []string{"", "/tmp/snapshot", "snapshot", "file://relative/path", "file://", "ftp://example.com", "https://"} {
		if _, err := Open(u); err == nil {
			t.Errorf("Open(%q): got no error", u)
		}
	}
}

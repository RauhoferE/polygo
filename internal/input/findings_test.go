package input

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/model"
)

// testdata/trivy.json was recorded with Trivy 0.76.1
// (trivy fs --scanners vuln --format json) on a project consisting of
//
//	go.mod                 jwt/v4 v4.5.0, jwt-go v3.2.0+incompatible, x/text v0.3.7,
//	                       example.com/forked v1.0.0 => github.com/gogo/protobuf v1.3.1,
//	                       gopkg.in/yaml.v3 v3.0.0 => ./yaml
//	tools/go.mod           jwt/v4 v4.4.0, x/text v0.3.7 (duplicates)
//	web/package-lock.json  lodash 4.17.20
const trivyFixture = "testdata/trivy.json"

func trivyFinding(id, module, version string) model.Finding {
	return model.Finding{ReportedID: id, Module: module, Version: version, Scanner: "trivy"}
}

func TestLoadFindingsTrivy(t *testing.T) {
	got, err := LoadFindings(Trivy{}, trivyFixture)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Finding{
		trivyFinding("CVE-2020-26160", "github.com/dgrijalva/jwt-go", "v3.2.0+incompatible"),
		trivyFinding("CVE-2021-3121", "github.com/gogo/protobuf", "v1.3.1"),
		trivyFinding("CVE-2024-51744", "github.com/golang-jwt/jwt/v4", "v4.4.0"),
		trivyFinding("CVE-2025-30204", "github.com/golang-jwt/jwt/v4", "v4.4.0"),
		trivyFinding("CVE-2024-51744", "github.com/golang-jwt/jwt/v4", "v4.5.0"),
		trivyFinding("CVE-2025-30204", "github.com/golang-jwt/jwt/v4", "v4.5.0"),
		trivyFinding("CVE-2022-32149", "golang.org/x/text", "v0.3.7"),
		trivyFinding("CVE-2026-56851", "golang.org/x/text", "v0.3.7"),
		trivyFinding("CVE-2026-56852", "golang.org/x/text", "v0.3.7"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestTrivyParse(t *testing.T) {
	const report = `{"SchemaVersion": 2, "Results": [
		{"Target": "go.mod", "Type": "gomod", "Vulnerabilities": [
			{"VulnerabilityID": "CVE-2023-39325", "PkgName": "golang.org/x/net", "InstalledVersion": "0.7.0"},
			{"VulnerabilityID": "CVE-2023-39325", "PkgName": "stdlib", "InstalledVersion": "v1.21.0"},
			{"VulnerabilityID": "GHSA-xxxx-yyyy-zzzz", "PkgName": "example.com/a", "InstalledVersion": "v1.0.0"},
			{"VulnerabilityID": "GO-2026-5932", "PkgName": "example.com/a", "InstalledVersion": "v1.0.0"}]},
		{"Target": "bin/app", "Type": "gobinary", "Vulnerabilities": [
			{"VulnerabilityID": "CVE-1", "PkgName": "example.com/b", "InstalledVersion": "v1.0.0"}]},
		{"Target": "sub/go.mod", "Type": "gomod"}]}`
	got, err := Trivy{}.Parse(strings.NewReader(report))
	if err != nil {
		t.Fatal(err)
	}
	want := []model.Finding{
		trivyFinding("CVE-2023-39325", "golang.org/x/net", "v0.7.0"),
		trivyFinding("CVE-2023-39325", "stdlib", "v1.21.0"),
		trivyFinding("GHSA-xxxx-yyyy-zzzz", "example.com/a", "v1.0.0"),
		trivyFinding("GO-2026-5932", "example.com/a", "v1.0.0"),
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestTrivyParseInvalid(t *testing.T) {
	for name, report := range map[string]string{
		"empty":          ``,
		"not JSON":       `Report Summary`,
		"truncated":      `{"SchemaVersion": 2, "Results": [`,
		"other JSON":     `{"matches": []}`,
		"unknown schema": `{"SchemaVersion": 3, "Results": []}`,
	} {
		if got, err := (Trivy{}).Parse(strings.NewReader(report)); err == nil {
			t.Errorf("%s: got %v and no error", name, got)
		}
	}
}

func TestLoadFindingsMissingFile(t *testing.T) {
	_, err := LoadFindings(Trivy{}, filepath.Join(t.TempDir(), "none.json"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("got error %v, want os.ErrNotExist", err)
	}
}

func TestCrossCheck(t *testing.T) {
	mods := []model.Module{
		{Path: "example.com/app", Main: true},
		{Path: "example.com/a", Version: "v1.0.0"},
		{Path: "example.com/bumped", Version: "v1.0.0",
			Replace: &model.Module{Path: "example.com/bumped", Version: "v1.1.0"}},
		{Path: "example.com/forked", Version: "v1.0.0",
			Replace: &model.Module{Path: "example.com/fork", Version: "v1.0.1"}},
		{Path: "example.com/local", Version: "v1.0.0",
			Replace: &model.Module{Path: "./local"}},
	}
	tests := []struct {
		module, version string
		reason          string // part of the expected reason, "" for a match
	}{
		{"example.com/app", "v0.0.0", ""},
		{"example.com/a", "v1.0.0", ""},
		{"example.com/a", "v0.9.0", "resolved version is v1.0.0"},
		{"example.com/bumped", "v1.1.0", ""},
		{"example.com/bumped", "v1.0.0", "resolved version is v1.1.0"},
		{"example.com/fork", "v1.0.1", ""},
		{"example.com/fork", "v1.0.0", "resolved version is v1.0.1"},
		{"example.com/forked", "v1.0.0", "replaced by example.com/fork@v1.0.1"},
		{"example.com/local", "v1.0.0", "replaced by ./local"},
		{"example.com/other", "v1.0.0", "not in the resolved graph"},
		{"stdlib", "v1.21.0", ""}, // not compared
	}
	for _, tt := range tests {
		f := trivyFinding("CVE-1", tt.module, tt.version)
		got := CrossCheck(mods, []model.Finding{f})
		if tt.reason == "" {
			if len(got) != 0 {
				t.Errorf("%s@%s: got %+v, want a match", tt.module, tt.version, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Finding != f || !strings.Contains(got[0].Reason, tt.reason) {
			t.Errorf("%s@%s: got %+v, want one mismatch %q", tt.module, tt.version, got, tt.reason)
		}
	}
}

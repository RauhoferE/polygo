package input

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/RauhoferE/polygo/internal/model"
)

// Trivy reads reports written by `trivy fs --format json`.
type Trivy struct{}

var _ Adapter = Trivy{}

// trivySchemaVersion is the only report format version we know.
const trivySchemaVersion = 2

// trivyReport is the part of Trivy's JSON report we need.
type trivyReport struct {
	SchemaVersion int
	Results       []struct {
		Type            string
		Vulnerabilities []struct {
			VulnerabilityID  string
			PkgName          string
			InstalledVersion string
		}
	}
}

func (Trivy) Name() string { return "trivy" }

// Parse keeps only results of type "gomod". Other ecosystems are irrelevant and
// "gobinary" results describe compiled binaries, but we analyse source code.
func (t Trivy) Parse(r io.Reader) ([]model.Finding, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	// Any other JSON object would otherwise look like a report without findings.
	switch report.SchemaVersion {
	case trivySchemaVersion:
	case 0:
		return nil, errors.New("not a Trivy JSON report: SchemaVersion is missing")
	default:
		return nil, fmt.Errorf("unsupported SchemaVersion %d, want %d", report.SchemaVersion, trivySchemaVersion)
	}

	var findings []model.Finding
	for _, res := range report.Results {
		if res.Type != "gomod" {
			continue
		}
		for _, v := range res.Vulnerabilities {
			version := v.InstalledVersion
			if !strings.HasPrefix(version, "v") { // older Trivy versions strip it
				version = "v" + version
			}
			findings = append(findings, model.Finding{
				ReportedID: v.VulnerabilityID,
				Module:     v.PkgName,
				Version:    version,
				Scanner:    t.Name(),
			})
		}
	}
	return findings, nil
}

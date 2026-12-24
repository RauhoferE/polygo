package input

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/RauhoferE/polygo/internal/model"
)

// Adapter reads the report of one vulnerability scanner. To support another
// scanner, implement Adapter; nothing after the input step knows the scanner's
// report format.
type Adapter interface {
	// Name identifies the scanner, it is used as Finding.Scanner.
	Name() string
	// Parse returns the findings that concern Go modules used from source.
	// Versions have a leading "v", as in go.mod. The result may contain
	// duplicates.
	Parse(r io.Reader) ([]model.Finding, error)
}

// LoadFindings reads the scanner report at path. The findings are deduplicated
// and sorted by module, version and ID.
func LoadFindings(a Adapter, path string) ([]model.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s report: %w", a.Name(), err)
	}
	defer f.Close()
	findings, err := a.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s report %s: %w", a.Name(), path, err)
	}
	slices.SortFunc(findings, func(x, y model.Finding) int {
		return cmp.Or(
			cmp.Compare(x.Module, y.Module),
			cmp.Compare(x.Version, y.Version),
			cmp.Compare(x.ReportedID, y.ReportedID),
		)
	})
	// Compares the whole finding: the same ID can affect several modules, e.g.
	// golang.org/x/net and stdlib.
	return slices.Compact(findings), nil
}

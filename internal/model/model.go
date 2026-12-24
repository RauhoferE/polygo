package model

// One entry of the resolved dependency graph.
//
// As in `go list -m`, Path and Version are the ones being required, which is
// what import paths refer to. If a replace directive applies, Replace holds the
// path and version that are really built; use Effective to get those.
type Module struct {
	Path    string
	Version string  // empty for the main module
	Dir     string  // source directory (of the replacement, if any); empty if not downloaded
	Main    bool    // the module under analysis
	Replace *Module // nil if not replaced; its Version is empty for a local directory
}

// Effective returns the module whose code is really built: the replacement if
// there is one, otherwise m itself.
func (m Module) Effective() Module {
	if m.Replace != nil {
		return *m.Replace
	}
	return m
}

// One scanner finding, normalised
type Finding struct {
	ReportedID string // Can be anything the scanner wrote
	Module     string
	Version    string
	Scanner    string
}

// One vulnerable function or method from the vulndb
type VulnSymbol struct {
	GoID    string
	Package string
	Symbol  string
}

// One concrete configuration
type BuildVector struct {
	GOOS, GOARCH string
	CGO          bool
	Tags         []string
	Env          map[string]string
}

// Class: the six result classes.
type Class int

const (
	ClassUnknown Class = iota // zero value, so a forgotten class is visible
	NeverPresent
	Unreachable
	ReachableAll
	ConfigDependent
	NoData
	NoGoVuln // the finding has no entry in the Go vulnerability database
)

// what Reach produces and Report prints
type Result struct {
	Finding Finding
	// AlsoReportedAs lists the other IDs the scanner reported for the same issue,
	// e.g. the GHSA ID if Finding has the CVE ID.
	AlsoReportedAs []string
	GoIDs          []string // sorted; empty if there is no Go vulnerability
	Symbols        []VulnSymbol
	Class          Class
	Condition      string // R(v) in build-constraint syntax, e.g. "linux && cgo"
	Witness        *BuildVector
}

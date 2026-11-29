package model

// One entry of the resolved dependency graph
type Module struct {
	Path    string
	Version string
	Dir     string
	Main    bool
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
	NoGoVuln
)

// what Reach produces and Report prints
type Result struct {
	Finding   Finding
	GoIDs     []string
	Symbols   []VulnSymbol
	Class     Class
	Condition string // R(v) in build-constraint syntax, e.g. "linux && cgo"
	Witness   *BuildVector
}

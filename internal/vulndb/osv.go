package vulndb

import "time"

// Entry is a vulnerability in the OSV format as used by the Go vulnerability
// database, see https://go.dev/doc/security/vuln/database. Only the fields we
// need are included.
type Entry struct {
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Withdrawn *time.Time `json:"withdrawn"` // nil if still valid
	Aliases   []string   `json:"aliases"`   // CVE and GHSA IDs
	Summary   string     `json:"summary"`
	Affected  []Affected `json:"affected"`
}

// Affected describes one affected module.
type Affected struct {
	Module            Module            `json:"package"` // OSV calls it package
	Ranges            []Range           `json:"ranges"`
	EcosystemSpecific EcosystemSpecific `json:"ecosystem_specific"`
}

// Module is identified by its path; "stdlib" and "toolchain" stand for the
// standard library and the go command.
type Module struct {
	Path      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

// Range lists the versions at which a module becomes affected or fixed.
type Range struct {
	Type   string  `json:"type"`
	Events []Event `json:"events"`
}

// Event has exactly one field set. Versions have no leading "v"; Introduced "0"
// means all versions from the start.
type Event struct {
	Introduced string `json:"introduced"`
	Fixed      string `json:"fixed"`
}

// EcosystemSpecific holds the Go specific part of Affected.
type EcosystemSpecific struct {
	// Packages is empty if the affected packages are not known.
	Packages []Package `json:"imports"`
	// CustomRanges is set if the affected versions cannot be expressed as
	// valid module versions. Ranges then covers more versions than are affected.
	CustomRanges []Range `json:"custom_ranges"`
}

// Package describes one affected package.
type Package struct {
	Path string `json:"path"`
	// GOOS and GOARCH list the affected platforms, empty means all.
	GOOS   []string `json:"goos"`
	GOARCH []string `json:"goarch"`
	// Symbols lists the affected functions ("Func") and methods ("Type.Method").
	// If empty, the whole package is affected.
	Symbols []string `json:"symbols"`
}

// ModuleVulns is an entry of index/modules.json: the vulnerabilities of a module.
type ModuleVulns struct {
	Path  string `json:"path"`
	Vulns []struct {
		ID       string    `json:"id"`
		Modified time.Time `json:"modified"`
		Fixed    string    `json:"fixed"` // latest fixed version, may be empty
	} `json:"vulns"`
}

// VulnAliases is an entry of index/vulns.json.
type VulnAliases struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
	Aliases  []string  `json:"aliases"`
}

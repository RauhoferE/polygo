package model

import (
	"slices"
	"strings"
)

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

// IsStdlib reports whether module is one of the names that vulndb and the scanners
// use for the standard library and the go command. They are out of scope.
func IsStdlib(module string) bool {
	return module == "stdlib" || module == "toolchain"
}

// One vulnerable function or method from the vulndb
type VulnSymbol struct {
	GoID    string
	Package string
	Symbol  string // "Func" or "Type.Method"
	// Platforms on which the symbol is vulnerable according to vulndb, empty for all.
	GOOS, GOARCH []string

	Class  Class  // of this symbol alone, ClassUnknown until it is decided
	Reason string // why it has the class, for humans
}

// One vulnerable package from the vulndb
type VulnPackage struct {
	GoID string
	Path string
}

// One concrete configuration
type BuildVector struct {
	GOOS, GOARCH string
	CGO          bool
	Compiler     string            // gc or gccgo
	Tags         []string          // for -tags: only those the toolchain does not set itself
	Env          map[string]string // other variables, e.g. GOAMD64 and GOEXPERIMENT
}

// Environ returns the environment variables of the configuration, sorted.
func (v BuildVector) Environ() []string {
	cgo := "0"
	if v.CGO {
		cgo = "1"
	}
	env := []string{"GOOS=" + v.GOOS, "GOARCH=" + v.GOARCH, "CGO_ENABLED=" + cgo}
	for name, value := range v.Env {
		env = append(env, name+"="+value)
	}
	slices.Sort(env)
	return env
}

// Flags returns the build flags of the configuration.
func (v BuildVector) Flags() []string {
	var flags []string
	if v.Compiler == "gccgo" {
		flags = append(flags, "-compiler=gccgo")
	}
	if len(v.Tags) > 0 {
		flags = append(flags, "-tags="+strings.Join(v.Tags, ","))
	}
	return flags
}

// String returns the configuration as it is written around a go command.
func (v BuildVector) String() string {
	return strings.Join(slices.Concat(v.Environ(), v.Flags()), " ")
}

// Class is the outcome for a finding: one of the six result classes, or
// NotAffected.
type Class int

const (
	ClassUnknown Class = iota // zero value, so a forgotten class is visible
	// The vulnerable code is never compiled into any valid build
	NeverPresent
	// The code is compiled but no call path from main or init reaches it
	Unreachable
	ReachableAll
	ConfigDependent
	NoData   // vulndb does not list the symbols of every affected package
	NoGoVuln // the finding has no entry in the Go vulnerability database
	// NotAffected means the reported version is outside the affected ranges in
	// vulndb. This is a disagreement between the scanner and vulndb and not a
	// reachability result, so it is reported separately.
	NotAffected
)

// what Reach produces and Report prints
type Result struct {
	Finding Finding
	// AlsoReportedAs lists the other IDs the scanner reported for the same issue,
	// e.g. the GHSA ID if Finding has the CVE ID.
	AlsoReportedAs []string
	GoIDs          []string     // sorted; empty if there is no Go vulnerability
	Symbols        []VulnSymbol // may be set even if the class is NoData
	// PackagesWithoutSymbols lists the affected packages for which vulndb has no
	// symbols. With class NoData, Symbols is not empty for a mixed entry, and both
	// are empty if the entry lists no packages.
	PackagesWithoutSymbols []VulnPackage
	Class                  Class
	Condition              string // R(v) in build-constraint syntax, e.g. "linux && cgo"
	Witness                *BuildVector
}

// FailureKind says why a package could not be loaded.
type FailureKind string

const (
	// Environmental: the configuration is valid, but cannot be analysed here.
	FailureCgo      FailureKind = "cgo"         // running cgo failed, e.g. without a C compiler for the platform
	FailureGenerate FailureKind = "go generate" // generated code or files are missing
	FailureCompiler FailureKind = "compiler"    // gccgo is needed, but not installed

	FailureOther FailureKind = "other"
)

// Environmental reports whether the build environment is the cause, and not the
// configuration or the code.
func (k FailureKind) Environmental() bool { return k != FailureOther }

// One package that could not be analysed in a sample
type LoadFailure struct {
	Package string // import path
	Kind    FailureKind
	Message string // of the first error that shows the cause
	// Cause is the package whose failure is the reason, if it is not the package itself.
	Cause string
}

// One file that was in no sample successfully
type NotAnalysed struct {
	Module, Path string
	Reasons      []LoadFailure // without duplicates, in the order of the samples
}

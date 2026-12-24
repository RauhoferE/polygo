package input

import (
	"strings"

	"github.com/RauhoferE/polygo/internal/model"
)

// stdlib is the module name that vulndb and the scanners use for the standard
// library.
const stdlib = "stdlib"

// Mismatch is a finding whose module and version are not what the analysed
// module is built with.
type Mismatch struct {
	Finding model.Finding
	Reason  string // for humans
}

// CrossCheck compares the findings with the resolved module graph and returns
// those that do not match it, in the order of findings. Typical causes are
// findings from a nested module's go.mod and an outdated report.
//
// Replaced modules are compared by their replacement, since that is the code
// that is built and what scanners report. Findings in the standard library
// never match, because it is not part of the module graph.
func CrossCheck(mods []model.Module, findings []model.Finding) []Mismatch {
	var out []Mismatch
	for _, f := range findings {
		if reason := mismatchReason(mods, f); reason != "" {
			out = append(out, Mismatch{Finding: f, Reason: reason})
		}
	}
	return out
}

// mismatchReason returns "" if f matches a module in mods.
func mismatchReason(mods []model.Module, f model.Finding) string {
	if f.Module == stdlib {
		return "standard library, its version depends on the Go toolchain and not on the module graph"
	}
	reason := "module is not in the resolved graph"
	for _, m := range mods {
		used := m.Effective()
		switch {
		case used.Path == f.Module && (m.Main || used.Version == f.Version):
			return ""
		case used.Path == f.Module:
			reason = "resolved version is " + used.Version
		case m.Path == f.Module:
			reason = "module is replaced by " + strings.TrimSuffix(used.Path+"@"+used.Version, "@")
		}
	}
	return reason
}

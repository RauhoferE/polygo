package constraints

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/RauhoferE/polygo/internal/logic"
)

// goMinor is the fixed Go version, 1.27. When changing it, check the tables that are
// copied from its sources: here, in platforms.go and in package logic.
const goMinor = 27

// Port is a platform for which the toolchain can build.
type Port struct {
	GOOS, GOARCH string
	CgoSupported bool
}

// LoadPorts returns the valid platforms of the installed Go toolchain, which has to be
// the fixed version.
func LoadPorts(ctx context.Context) ([]Port, error) {
	version, err := runGo(ctx, "env", "GOVERSION")
	if err != nil {
		return nil, err
	}
	if v := strings.TrimSpace(string(version)); !isFixedVersion(v) {
		return nil, fmt.Errorf("the go command is %s, need go1.%d", v, goMinor)
	}
	out, err := runGo(ctx, "tool", "dist", "list", "-json")
	if err != nil {
		return nil, err
	}
	var ports []Port
	if err := json.Unmarshal(out, &ports); err != nil {
		return nil, fmt.Errorf("go tool dist list: %w", err)
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("go tool dist list: no platforms")
	}
	for _, p := range ports {
		if !knownOS[p.GOOS] || !knownArch[p.GOARCH] {
			return nil, fmt.Errorf("go tool dist list: unknown platform %s/%s", p.GOOS, p.GOARCH)
		}
	}
	return ports, nil
}

// isFixedVersion accepts all releases of the version, e.g. go1.27rc1 and go1.27.4.
func isFixedVersion(version string) bool {
	return regexp.MustCompile(fmt.Sprintf(`^go1\.%d([^0-9]|$)`, goMinor)).MatchString(version)
}

func runGo(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "go", args...)
	// A go.mod in the current directory must not select another toolchain.
	cmd.Env = append(cmd.Environ(), "GOTOOLCHAIN=local")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// Toolchain returns Φ_toolchain, the formula that holds in the configurations the
// toolchain can produce. b is a [logic.Manager] or a [logic.Solver], and reg the
// registry of a [Table], which has all variables needed.
//
// The implied tags, e.g. that GOOS=android also sets linux, and unix are not part of
// it: package logic resolves them when it converts an expression. The variable linux
// means GOOS=linux only, so android ⇒ linux would be wrong for variables.
func Toolchain[T any](b logic.Formulas[T], reg *logic.Registry, ports []Port) T {
	// One GOOS and GOARCH, which are a port, and cgo only if it supports that.
	var valid, cgo []T
	for _, p := range ports {
		f := b.And(b.Var(p.GOOS), b.Var(p.GOARCH))
		valid = append(valid, f)
		if p.CgoSupported {
			cgo = append(cgo, f)
		}
	}
	rules := []T{
		b.ExactlyOne(b.Vars(reg.GOOS()...)...),
		b.ExactlyOne(b.Vars(reg.GOARCH()...)...),
		b.Or(valid...),
		b.Implies(b.Var(logic.Cgo), b.Or(cgo...)),
		b.ExactlyOne(b.Vars(compilers...)...),
	}

	// A GOARCH has the tags of one of its settings, and no others do.
	possible := map[string]bool{}
	for _, m := range microarchs {
		tags := m.tags()
		var settings []T
		for _, s := range m.settings {
			var fs []T
			for _, tag := range tags {
				f := b.Var(tag)
				if !slices.Contains(s.tags, tag) {
					f = b.Not(f)
				}
				fs = append(fs, f)
			}
			settings = append(settings, b.And(fs...))
		}
		none := b.Not(b.Or(b.Vars(tags...)...))
		rules = append(rules,
			b.Implies(b.Var(m.goarch), b.Or(settings...)),
			b.Implies(b.Not(b.Var(m.goarch)), none))
		for _, tag := range tags {
			possible[tag] = true
		}
	}
	// These experiments cannot be changed.
	for _, tag := range reg.Tags() {
		if name := strings.TrimPrefix(tag, experimentPrefix); name == "regabiwrappers" || name == "regabiargs" {
			rules = append(rules, b.Iff(b.Var(tag), b.Or(b.Vars(regabi...)...)))
		}
	}
	for _, tag := range releaseTags() {
		possible[tag] = true
		rules = append(rules, b.Var(tag))
	}

	// Files can also ask for later releases and features that do not exist.
	for _, tag := range reg.Tags() {
		if kind := KindOf(tag); (kind == ReleaseTag || kind == MicroarchTag) && !possible[tag] {
			rules = append(rules, b.Not(b.Var(tag)))
		}
	}
	return b.And(rules...)
}

// toolchainTags returns all tags the toolchain can set, except for GOOS, GOARCH and
// cgo.
func toolchainTags() []string {
	tags := slices.Concat(compilers, releaseTags())
	for _, m := range microarchs {
		tags = append(tags, m.tags()...)
	}
	return tags
}

var compilers = []string{"gc", "gccgo"}

// releaseTags returns go1.1 to go1.27. See defaultReleaseTags in go/build/build.go.
func releaseTags() []string {
	var tags []string
	for i := 1; i <= goMinor; i++ {
		tags = append(tags, fmt.Sprintf("go1.%d", i))
	}
	return tags
}

// microarch holds the tags of a GOARCH for each setting of its variable, e.g. GOAMD64.
type microarch struct {
	goarch   string
	env      string
	settings []setting
}

type setting struct {
	value string
	tags  []string
}

// tags returns the tags of all settings.
func (m microarch) tags() []string {
	var tags []string
	for _, s := range m.settings {
		tags = append(tags, s.tags...)
	}
	slices.Sort(tags)
	return slices.Compact(tags)
}

// microarchs is copied from Go 1.27, src/internal/buildcfg/cfg.go: the tags are in
// gogoarchTags, the settings in goamd64, goarm, ParseGoarm64 etc. The remaining GOARCH
// values have no such tags.
var microarchs = []microarch{
	{"386", "GO386", oneOf("386", "sse2", "softfloat")},
	{"amd64", "GOAMD64", levels("amd64", "v1", "v2", "v3", "v4")},
	{"arm", "GOARM", levels("arm", "5", "6", "7")},
	{"arm64", "GOARM64", arm64Levels()},
	{"mips", "GOMIPS", oneOf("mips", "hardfloat", "softfloat")},
	{"mipsle", "GOMIPS", oneOf("mipsle", "hardfloat", "softfloat")},
	{"mips64", "GOMIPS64", oneOf("mips64", "hardfloat", "softfloat")},
	{"mips64le", "GOMIPS64", oneOf("mips64le", "hardfloat", "softfloat")},
	{"ppc64", "GOPPC64", levels("ppc64", "power8", "power9", "power10")},
	{"ppc64le", "GOPPC64", levels("ppc64le", "power8", "power9", "power10")},
	{"riscv64", "GORISCV64", levels("riscv64", "rva20u64", "rva22u64", "rva23u64")},
	{"wasm", "GOWASM", []setting{{"", []string{"wasm.satconv", "wasm.signext"}}}}, // always set, whatever its value
}

// oneOf returns the settings of which each sets only its own tag.
func oneOf(goarch string, names ...string) []setting {
	var settings []setting
	for _, name := range names {
		settings = append(settings, setting{name, []string{goarch + "." + name}})
	}
	return settings
}

// levels returns the settings of which each also sets the tags of all before it.
func levels(goarch string, names ...string) []setting {
	var settings []setting
	var tags []string
	for _, name := range names {
		tags = append(tags, goarch+"."+name)
		settings = append(settings, setting{name, slices.Clone(tags)})
	}
	return settings
}

// arm64Levels returns v8.0 to v8.9 and v9.0 to v9.5, where v9.N includes v8.(N+5) but
// not the other way round.
func arm64Levels() []setting {
	v8 := levels("arm64", "v8.0", "v8.1", "v8.2", "v8.3", "v8.4", "v8.5", "v8.6", "v8.7", "v8.8", "v8.9")
	v9 := levels("arm64", "v9.0", "v9.1", "v9.2", "v9.3", "v9.4", "v9.5")
	settings := v8
	for i, s := range v9 {
		settings = append(settings, setting{s.value, slices.Concat(v8[min(i+5, 9)].tags, s.tags)})
	}
	return settings
}

const experimentPrefix = "goexperiment."

// experiments are the names GOEXPERIMENT accepts, each also with "no" in front of it.
// Copied from Go 1.27, src/internal/goexperiment/flags.go, except for the two about
// regabi, which depend on the GOARCH only.
var experiments = map[string]bool{
	"arenas":                true,
	"boringcrypto":          true,
	"cgocheck2":             true,
	"dwarf5":                true,
	"fieldtrack":            true,
	"greenteagc":            true,
	"heapminimum512kib":     true,
	"jsonv2":                true,
	"loopvar":               true,
	"mapsplitgroup":         true,
	"newinliner":            true,
	"preemptibleloops":      true,
	"randomizedheapbase64":  true,
	"runtimefreegc":         true,
	"runtimesecret":         true,
	"simd":                  true,
	"sizespecializedmalloc": true,
	"staticlockranking":     true,
}

// regabi are the GOARCH values with the experiments regabiwrappers and regabiargs. See
// ParseGOEXPERIMENT in Go 1.27, src/internal/buildcfg/exp.go.
var regabi = []string{"amd64", "arm64", "loong64", "ppc64", "ppc64le", "riscv64", "s390x"}

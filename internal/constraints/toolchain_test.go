package constraints

import (
	"go/build/constraint"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/RauhoferE/polygo/internal/logic"
)

func loadPorts(t *testing.T) []Port {
	t.Helper()
	ports, err := LoadPorts(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ports
}

// filesWith returns one file for each constraint.
func filesWith(t *testing.T, lines ...string) []File {
	t.Helper()
	files := make([]File, len(lines))
	for i, line := range lines {
		x, err := constraint.Parse("//go:build " + line)
		if err != nil {
			t.Fatal(err)
		}
		files[i].Line = x
	}
	return files
}

// TestToolchain checks expressions together with Φ_toolchain, as a BDD and as CNF.
func TestToolchain(t *testing.T) {
	const never, some, always = "never", "some", "always"
	tests := []struct{ line, want string }{
		// Platforms
		{"linux && amd64 && cgo", some},
		{"linux && amd64 && !cgo", some},
		{"windows && linux", never},
		{"amd64 && arm64", never},
		{"windows && s390x", never},
		{"js && wasm", some},
		{"js && !wasm", never},
		{"nacl || zos || hurd || sparc64", never}, // known, but no port
		{"js && cgo", never},
		{"plan9 && cgo", never},

		// Implied tags
		{"windows && unix", never},
		{"plan9 && unix", never},
		{"linux && !unix", never},
		{"unix || windows || plan9 || js || wasip1", always},
		{"android && !linux", never},
		{"illumos && !solaris", never},
		{"ios && !darwin", never},
		{"linux && !android", some},
		{"solaris && !illumos", some},
		{"darwin && !ios", some},

		// Release tags and compiler
		{"go1.1 && go1.2 && go1.26 && go1.27", always},
		{"go1.28", never},
		{"go1.100", never},
		{"!go1.21", never},
		{"gc && gccgo", never},
		{"gc", some},
		{"gccgo", some},
		{"gc || gccgo", always},

		// Microarchitecture
		{"amd64.v3 && !amd64", never},
		{"amd64.v3 && arm64", never},
		{"amd64.v4 && !amd64.v1", never},
		{"amd64.v3 && !amd64.v2", never},
		{"amd64.v3 && !amd64.v4", some},
		{"amd64 && !amd64.v1", never}, // the lowest level is always set
		{"amd64.v5", never},
		{"arm.7 && !arm.6", never},
		{"arm.5 && arm64", never},
		{"arm64.v8.2 && !arm64.v8.1", never},
		{"arm64.v9.0 && !arm64.v8.5", never},
		{"arm64.v9.0 && !arm64.v8.6", some},
		{"arm64.v9.5 && !arm64.v8.9", never},
		{"arm64.v8.9 && !arm64.v9.0", some},
		{"386.sse2 && 386.softfloat", never},
		{"386 && !386.sse2 && !386.softfloat", never},
		{"mips64le.softfloat && mips64le", some},
		{"mips64le.softfloat && mips64", never},
		{"ppc64le.power10 && !ppc64le.power9", never},
		{"riscv64.rva22u64 && !riscv64.rva20u64", never},
		{"wasm && !wasm.satconv", never},

		// Experiments
		{"goexperiment.jsonv2", some},
		{"amd64 && !goexperiment.regabiargs", never},
		{"386 && goexperiment.regabiwrappers", never},

		// User tags are free
		{"foo", some},
		{"foo && !bar", some},
		{"windows && foo && bar", some},
	}
	var lines []string
	for _, tt := range tests {
		lines = append(lines, tt.line)
	}
	ports := loadPorts(t)
	table := newTable(t, filesWith(t, lines...))
	m, s := table.Logic, logic.NewSolver(table.Registry)
	phi := Toolchain(m, table.Registry, ports)
	s.Assert(Toolchain(s, table.Registry, ports))
	for i, tt := range tests {
		pc := table.Files[i].PC
		f, err := s.Expr(table.Files[i].Line)
		if err != nil {
			t.Fatal(err)
		}
		for name, possible := range map[string][2]bool{
			"BDD": {m.Satisfiable(m.And(phi, pc)), m.Satisfiable(m.And(phi, m.Not(pc)))},
			"CNF": {s.Satisfiable(f), s.Satisfiable(s.Not(f))},
		} {
			got := map[[2]bool]string{{true, false}: always, {true, true}: some, {false, true}: never}[possible]
			if got != tt.want {
				t.Errorf("%s: %s holds in %q valid configurations, want %q", name, tt.line, got, tt.want)
			}
		}
	}
}

// TestToolchainPorts counts the pairs of GOOS and GOARCH that are possible.
func TestToolchainPorts(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "tool", "dist", "list").Output()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Fields(string(out))

	table := newTable(t, nil)
	m := table.Logic
	phi := Toolchain(m, table.Registry, loadPorts(t))
	var got []string
	for _, goos := range table.Registry.GOOS() {
		for _, goarch := range table.Registry.GOARCH() {
			if m.Satisfiable(m.And(phi, m.Var(goos), m.Var(goarch))) {
				got = append(got, goos+"/"+goarch)
			}
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("%d possible platforms %v,\nwant %d: %v", len(got), got, len(want), want)
	}
}

// TestMicroarchs compares the tags of every setting with those of the go command, and
// checks that Φ_toolchain allows these and no other sets of tags.
func TestMicroarchs(t *testing.T) {
	settings := map[string]struct {
		env     string
		valid   []string
		invalid []string // the next ones, to notice when Go adds them
	}{
		"386":      {"GO386", []string{"sse2", "softfloat"}, nil}, // go list accepts anything,
		"amd64":    {"GOAMD64", []string{"v1", "v2", "v3", "v4"}, []string{"v0", "v5"}},
		"arm":      {"GOARM", []string{"5", "6", "7"}, []string{"4", "8"}},
		"arm64":    {"GOARM64", nil, []string{"v8.10", "v9.6", "v10.0"}},
		"loong64":  {},
		"mips":     {"GOMIPS", []string{"hardfloat", "softfloat"}, nil},
		"mipsle":   {"GOMIPS", []string{"hardfloat", "softfloat"}, nil},
		"mips64":   {"GOMIPS64", []string{"hardfloat", "softfloat"}, nil},
		"mips64le": {"GOMIPS64", []string{"hardfloat", "softfloat"}, nil},
		"ppc64":    {"GOPPC64", []string{"power8", "power9", "power10"}, []string{"power7", "power11"}},
		"ppc64le":  {"GOPPC64", []string{"power8", "power9", "power10"}, []string{"power7", "power11"}},
		"riscv64":  {"GORISCV64", []string{"rva20u64", "rva22u64", "rva23u64"}, []string{"rva24u64", "rva25u64"}},
		"s390x":    {},
		"wasm":     {"GOWASM", []string{"", "satconv", "signext"}, nil},
	}
	arm64 := settings["arm64"]
	for _, minor := range "0123456789" {
		arm64.valid = append(arm64.valid, "v8."+string(minor))
	}
	for _, minor := range "012345" {
		arm64.valid = append(arm64.valid, "v9."+string(minor))
	}
	settings["arm64"] = arm64

	ports := loadPorts(t)
	for _, p := range ports {
		if _, ok := settings[p.GOARCH]; !ok {
			t.Errorf("no settings for GOARCH=%s", p.GOARCH)
		}
	}
	for goarch, setting := range settings {
		t.Run(goarch, func(t *testing.T) {
			t.Parallel()
			port := ports[slices.IndexFunc(ports, func(p Port) bool { return p.GOARCH == goarch })]
			toolTags := func(value string) (tags []string, err error) {
				cmd := exec.CommandContext(t.Context(), "go", "list", "-f", `{{join context.ToolTags " "}}`, "unsafe")
				cmd.Env = append(cmd.Environ(), "GOFLAGS=", "GOOS="+port.GOOS, "GOARCH="+goarch)
				if setting.env != "" {
					cmd.Env = append(cmd.Env, setting.env+"="+value)
				}
				out, err := cmd.Output()
				tags = slices.DeleteFunc(strings.Fields(string(out)), func(tag string) bool { return KindOf(tag) != MicroarchTag })
				slices.Sort(tags)
				return tags, err
			}
			if setting.env == "" {
				setting.valid = []string{""}
			}
			var want [][]string // sets of tags the go command uses
			for _, value := range setting.valid {
				tags, err := toolTags(value)
				if err != nil {
					t.Fatalf("%s=%s: %v", setting.env, value, err)
				}
				want = append(want, tags)
			}
			slices.SortFunc(want, slices.Compare)
			want = slices.CompactFunc(want, slices.Equal)
			for _, value := range setting.invalid {
				// The go command does not report all invalid values, but uses the default.
				tags, err := toolTags(value)
				if err == nil && !slices.ContainsFunc(want, func(set []string) bool { return slices.Equal(set, tags) }) {
					t.Errorf("%s=%s sets %v, microarchs has to be updated", setting.env, value, tags)
				}
			}

			// Every model of Φ_toolchain with this GOARCH, one set of tags at a time.
			table := newTable(t, nil)
			m := table.Logic
			rest := m.And(Toolchain(m, table.Registry, ports), m.Var(goarch))
			var got [][]string
			for len(got) <= len(want) {
				model, ok := m.Model(rest)
				if !ok {
					break
				}
				same := m.True()
				var set []string
				for _, tag := range table.Registry.Tags() {
					if KindOf(tag) != MicroarchTag {
						continue
					}
					v := m.Var(tag)
					if slices.Contains(model, tag) {
						set = append(set, tag)
					} else {
						v = m.Not(v)
					}
					same = m.And(same, v)
				}
				got = append(got, set)
				rest = m.And(rest, m.Not(same))
			}
			slices.SortFunc(got, slices.Compare)
			if !slices.EqualFunc(got, want, slices.Equal) {
				t.Errorf("possible sets of tags:\n%v\nthe go command uses:\n%v", got, want)
			}
		})
	}
}

func TestReleaseTags(t *testing.T) {
	out, err := exec.CommandContext(t.Context(), "go", "list", "-f", `{{join context.ReleaseTags " "}}`, "unsafe").Output()
	if err != nil {
		t.Fatal(err)
	}
	if got, want := releaseTags(), strings.Fields(string(out)); !slices.Equal(got, want) {
		t.Errorf("releaseTags() = %v, the go command has %v", got, want)
	}
}

func TestFixedVersion(t *testing.T) {
	for version, want := range map[string]bool{
		"go1.27": true, "go1.27.4": true, "go1.27rc1": true, "go1.27.4 X:jsonv2": true,
		"go1.26.9": false, "go1.28": false, "go1.2": false, "go1.270": false, "devel go1.27-abc": false, "": false,
	} {
		if got := isFixedVersion(version); got != want {
			t.Errorf("isFixedVersion(%q) = %v", version, got)
		}
	}
}

// TestToolchainKinds checks that every variable of the toolchain is recognised as such.
func TestToolchainKinds(t *testing.T) {
	for _, tag := range toolchainTags() {
		if KindOf(tag) == UserTag {
			t.Errorf("%s is a user tag", tag)
		}
	}
	if got := newTable(t, nil).UserTags(); len(got) != 0 {
		t.Errorf("user tags without files: %v", got)
	}
}

// TestExperiments compares the names with the fields in the toolchain, and the GOARCH
// values with regabi with the tags of the go command.
func TestExperiments(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(goSrc(t), "internal", "goexperiment", "flags.go"))
	if err != nil {
		t.Fatal(err)
	}
	_, fields, ok := strings.Cut(string(src), "type Flags struct {")
	if !ok {
		t.Fatal("no Flags in flags.go")
	}
	fields, _, _ = strings.Cut(fields, "\n}")
	want := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\t(\w+)\s+bool$`).FindAllStringSubmatch(fields, -1) {
		want[strings.ToLower(m[1])] = true
	}
	delete(want, "regabiwrappers")
	delete(want, "regabiargs")
	if !maps.Equal(experiments, want) {
		t.Errorf("experiments:\n%v\nthe toolchain has:\n%v", experiments, want)
	}

	ports := loadPorts(t)
	for goarch := range knownArch {
		i := slices.IndexFunc(ports, func(p Port) bool { return p.GOARCH == goarch })
		if i < 0 {
			continue
		}
		tags := goCmd(t, config{ports[i].GOOS, goarch, "0"}, "", "list", "-f", `{{join context.ToolTags " "}}`, "unsafe")
		if got, want := slices.Contains(regabi, goarch), strings.Contains(tags, "goexperiment.regabiargs"); got != want {
			t.Errorf("%s: regabi %v, the go command says %v", goarch, got, want)
		}
	}
}

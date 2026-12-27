package constraints

import (
	"fmt"
	"slices"
	"strings"

	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

// Vector turns a model of Φ into the settings that make the go command use exactly this
// configuration, as far as it matters for the files of the table.
//
// Only user tags are passed with -tags. The toolchain sets the others: release tags by
// its version, microarchitecture tags by GOAMD64 etc., and experiments by GOEXPERIMENT.
// The latter lists also the experiments that are off, as some are on by default.
func (t *Table) Vector(config logic.Model) (model.BuildVector, error) {
	is := func(name string) bool { return slices.Contains(config, name) }
	only := func(names []string) (string, error) {
		set := slices.DeleteFunc(slices.Clone(names), func(name string) bool { return !is(name) })
		if len(set) != 1 {
			return "", fmt.Errorf("invalid configuration: %v set, need exactly one of %v", set, names)
		}
		return set[0], nil
	}
	v := model.BuildVector{CGO: is(logic.Cgo), Env: map[string]string{}}
	var err error
	if v.GOOS, err = only(t.Registry.GOOS()); err != nil {
		return model.BuildVector{}, err
	}
	if v.GOARCH, err = only(t.Registry.GOARCH()); err != nil {
		return model.BuildVector{}, err
	}
	if v.Compiler, err = only(compilers); err != nil {
		return model.BuildVector{}, err
	}

	for _, m := range microarchs {
		if m.goarch != v.GOARCH {
			continue
		}
		set := slices.DeleteFunc(m.tags(), func(tag string) bool { return !is(tag) })
		i := slices.IndexFunc(m.settings, func(s setting) bool {
			return len(s.tags) == len(set) && !slices.ContainsFunc(s.tags, func(tag string) bool { return !is(tag) })
		})
		if i < 0 {
			return model.BuildVector{}, fmt.Errorf("invalid configuration: no %s sets %v", m.env, set)
		}
		if value := m.settings[i].value; value != "" {
			v.Env[m.env] = value
		}
	}

	var changed []string
	for _, tag := range t.Registry.Tags() {
		name := strings.TrimPrefix(tag, experimentPrefix)
		switch {
		case KindOf(tag) == UserTag && is(tag):
			v.Tags = append(v.Tags, tag)
		case KindOf(tag) != ExperimentTag || !experiments[name]:
		case is(tag):
			changed = append(changed, name)
		default:
			changed = append(changed, "no"+name)
		}
	}
	if len(changed) > 0 {
		v.Env["GOEXPERIMENT"] = strings.Join(changed, ",")
	}
	return v, nil
}

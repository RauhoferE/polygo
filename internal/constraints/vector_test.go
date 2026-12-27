package constraints

import (
	"reflect"
	"testing"

	"github.com/RauhoferE/polygo/internal/logic"
	"github.com/RauhoferE/polygo/internal/model"
)

func TestVector(t *testing.T) {
	table := newTable(t, filesWith(t, "foo && bar && unix && goexperiment.jsonv2 && goexperiment.arenas && goexperiment.regabiargs && go1.99"))
	config := logic.Model{"linux", "arm64", "cgo", "arm64.v8.0", "arm64.v8.1", "foo", "gc", "go1.1", "go1.2",
		"goexperiment.arenas", "goexperiment.regabiargs"}
	want := model.BuildVector{GOOS: "linux", GOARCH: "arm64", CGO: true, Compiler: "gc", Tags: []string{"foo"},
		Env: map[string]string{"GOARM64": "v8.1", "GOEXPERIMENT": "arenas,nojsonv2"}}
	got, err := table.Vector(config)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v, want %v", got, err, want)
	}

	for _, config := range []logic.Model{
		{"amd64", "amd64.v1", "gc"},                     // no GOOS
		{"linux", "windows", "amd64", "amd64.v1", "gc"}, // two
		{"linux", "gc"},                                 // no GOARCH
		{"linux", "s390x"},                              // no compiler
		{"linux", "amd64", "gc"},                        // no level
		{"linux", "amd64", "gc", "amd64.v2"},            // without v1
	} {
		if v, err := table.Vector(config); err == nil {
			t.Errorf("no error for %v, but %v", config, v)
		}
	}
}

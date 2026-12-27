package model

import "testing"

func TestEffective(t *testing.T) {
	m := Module{Path: "a", Version: "v1.0.0"}
	if got := m.Effective(); got != m {
		t.Errorf("not replaced: got %+v", got)
	}
	r := Module{Path: "b", Version: "v2.0.0"}
	m.Replace = &r
	if got := m.Effective(); got != r {
		t.Errorf("replaced: got %+v, want %+v", got, r)
	}
}

func TestBuildVector(t *testing.T) {
	v := BuildVector{GOOS: "linux", GOARCH: "amd64", CGO: true, Compiler: "gc"}
	if got, want := v.String(), "CGO_ENABLED=1 GOARCH=amd64 GOOS=linux"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	v = BuildVector{GOOS: "linux", GOARCH: "arm64", Compiler: "gccgo", Tags: []string{"a", "b"},
		Env: map[string]string{"GOEXPERIMENT": "nojsonv2", "GOARM64": "v8.0"}}
	if got, want := v.String(), "CGO_ENABLED=0 GOARCH=arm64 GOARM64=v8.0 GOEXPERIMENT=nojsonv2 GOOS=linux -compiler=gccgo -tags=a,b"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

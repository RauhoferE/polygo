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

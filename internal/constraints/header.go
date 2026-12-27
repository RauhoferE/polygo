package constraints

import (
	"bytes"
	"errors"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
)

// header is what the beginning of a Go file, up to and including the imports,
// says about when the file is built.
type header struct {
	line          constraint.Expr // from //go:build or // +build lines, nil if none
	cgo           bool            // imports "C"
	documentation bool            // is in package documentation, which is never built
	name          string          // package name
	imports       []string        // import paths without "C", sorted
}

func parseHeader(src []byte) (header, error) {
	src = bytes.TrimPrefix(src, []byte("\ufeff")) // byte order mark
	var h header
	var err error
	if h.line, err = lineConstraint(src); err != nil {
		return header{}, err
	}
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ImportsOnly|parser.SkipObjectResolution)
	if err != nil {
		return header{}, err
	}
	h.name = f.Name.Name
	h.documentation = h.name == "documentation"
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			return header{}, err
		}
		if p == "C" {
			h.cgo = true
		} else {
			h.imports = append(h.imports, p)
		}
	}
	slices.Sort(h.imports)
	h.imports = slices.Compact(h.imports)
	return h, nil
}

// lineConstraint returns the constraint given by the //go:build line or, if
// there is none, by the // +build lines. It returns nil if there are neither.
//
// It accepts the same positions as go/build: a //go:build line can be anywhere
// before the package clause, except in a /* */ comment. // +build lines have to
// be at the top, preceded only by blank lines and // comments, and followed by
// a blank line.
func lineConstraint(src []byte) (constraint.Expr, error) {
	var goBuild string
	var plusBuild, pending []string // pending lines still need a blank line
	top, inBlock := true, false
	for raw := range bytes.Lines(src) {
		line := string(bytes.TrimSpace(raw))
		if line == "" && top {
			plusBuild = append(plusBuild, pending...)
			pending = nil
			continue
		}
		if !strings.HasPrefix(line, "//") {
			top = false
		}
		switch {
		case !inBlock && constraint.IsGoBuild(line):
			if goBuild != "" {
				return nil, errors.New("multiple //go:build lines")
			}
			goBuild = line
		case top && constraint.IsPlusBuild(line):
			pending = append(pending, line)
		}
		var code bool
		if code, inBlock = hasCode(line, inBlock); code {
			break // the package clause
		}
	}

	if goBuild != "" {
		return constraint.Parse(goBuild)
	}
	var expr constraint.Expr
	for _, line := range plusBuild {
		if x, err := constraint.Parse(line); err == nil { // go/build ignores invalid ones
			expr = and(expr, x)
		}
	}
	return expr, nil
}

// hasCode reports whether line contains anything but comments, and whether a
// /* */ comment is still open at its end. inBlock says if one is at its start.
func hasCode(line string, inBlock bool) (code, stillInBlock bool) {
	for line != "" {
		switch {
		case inBlock:
			_, rest, closed := strings.Cut(line, "*/")
			if !closed {
				return false, true
			}
			inBlock = false
			line = strings.TrimSpace(rest)
		case strings.HasPrefix(line, "//"):
			return false, false
		case strings.HasPrefix(line, "/*"):
			inBlock = true
			line = line[len("/*"):]
		default:
			return true, false
		}
	}
	return false, inBlock
}

// and returns the conjunction of x and y, either of which can be nil for true.
func and(x, y constraint.Expr) constraint.Expr {
	switch {
	case x == nil:
		return y
	case y == nil:
		return x
	}
	return &constraint.AndExpr{X: x, Y: y}
}

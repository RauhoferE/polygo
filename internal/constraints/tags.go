package constraints

import (
	"regexp"
	"strings"

	"github.com/RauhoferE/polygo/internal/logic"
)

// TagKind says what decides whether a build tag is set.
type TagKind int

const (
	UserTag      TagKind = iota // free: only set with -tags
	GOOSTag                     // a GOOS value, or unix, which stands for several
	GOARCHTag                   // a GOARCH value
	CgoTag                      // CGO_ENABLED
	CompilerTag                 // gc or gccgo
	ReleaseTag                  // go1.N, set by Go 1.N and later
	MicroarchTag                // GOAMD64, GOARM64 etc., e.g. amd64.v3
)

var releaseTag = regexp.MustCompile(`^go1\.[1-9][0-9]*$`)

// KindOf returns the kind of a build tag or of a variable of the same name.
//
// GOOS and GOARCH values include those that Go only knows, such as nacl. Everything
// that starts with a GOARCH value and a dot counts as a microarchitecture tag, even
// if there is no such feature.
func KindOf(tag string) TagKind {
	arch, _, dotted := strings.Cut(tag, ".")
	switch {
	case knownOS[tag] || tag == "unix":
		return GOOSTag
	case knownArch[tag]:
		return GOARCHTag
	case tag == logic.Cgo:
		return CgoTag
	case tag == "gc" || tag == "gccgo":
		return CompilerTag
	case releaseTag.MatchString(tag):
		return ReleaseTag
	case dotted && knownArch[arch]:
		return MicroarchTag
	}
	return UserTag
}

// Package unused is not imported by the app, so example.com/pruned is only in
// the module graph.
package unused

import "example.com/pruned"

const Name = pruned.Name

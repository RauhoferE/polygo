package direct

import "example.com/indirect"

func Name() string { return "direct+" + indirect.Name }

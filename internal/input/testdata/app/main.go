package main

import (
	"example.com/direct"
	"example.com/forked"
	"example.com/local"
)

func main() { println(direct.Name(), forked.Name, local.Name) }

// Package callgraph is the callgraph component of the pipeline. [Load] loads and type
// checks the packages of the application in one configuration, and a [Tracker] records
// which files could be analysed in any of them. [Build] computes the call graph of the
// loaded packages.
package callgraph

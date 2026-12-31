// Command vendorhash keeps flakehashes.json in step with go.mod and go.sum.
package main

import (
	"os"

	"github.com/kradalby/tsnixcache/flakehash"
)

func main() { os.Exit(flakehash.Main(os.Args[1:])) }

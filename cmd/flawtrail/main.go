// The command line tool for Flawtrail. Run flawtrail --help for what it does.
package main

import (
	"os"
	_ "time/tzdata"

	"github.com/flawtrail/flawtrail-go/internal/cli"
)

func main() { os.Exit(cli.Main()) }

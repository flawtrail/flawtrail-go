package cli

import (
	"os"
	"syscall"
)

// endings are Ctrl C, and closing the window or signing out.
var endings = []os.Signal{os.Interrupt, syscall.SIGTERM}

// surviveClosedOutput does nothing: writing just fails here.
func surviveClosedOutput() {}

// dieOf does nothing: a program ends with a code here, not by a signal.
func dieOf(os.Signal) {}

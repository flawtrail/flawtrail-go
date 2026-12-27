//go:build unix

package cli

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

// endings are the signals that end a command.
var endings = []os.Signal{os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP}

// surviveClosedOutput keeps us alive when whoever reads our output leaves, as with | head. The
// command is told, by its own output closing, and what it did still goes in the log.
func surviveClosedOutput() { signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE) }

// dieOf ends this process with a signal, unless that writes a core dump.
func dieOf(s os.Signal) {
	sig, ok := s.(syscall.Signal)
	if !ok || (sig != syscall.SIGINT && sig != syscall.SIGTERM && sig != syscall.SIGHUP && sig != syscall.SIGKILL) {
		return
	}
	signal.Reset(sig)
	if syscall.Kill(os.Getpid(), sig) == nil {
		time.Sleep(time.Second)
	}
}

// Package capture runs a command as if somebody had typed it, and can keep a copy of what
// it writes.
//
// Without a copy the command gets the terminal, or the files, that we have ourselves:
// nothing stands in between. With a copy, what it writes goes through us. When that is a
// terminal the command gets another terminal to write to, so that it still shows colours
// and progress. On Unix it keeps the real one for reading. On Windows, where a program has
// one console for both, what you type is passed on.
package capture

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"sync"
)

// Command is what to run.
type Command struct {
	// Path is the file, Args are what was typed, with the name first.
	Path string
	Args []string
	// Stdin, Stdout and Stderr are ours.
	Stdin, Stdout, Stderr *os.File
	// Copy gets what the command writes. Nil: nobody looks at it.
	Copy io.Writer
	// Signals are passed on to the command, except for those that the terminal gives to it too.
	Signals <-chan os.Signal
}

// End is how a command ended.
type End struct {
	// Code is what it ended with. After a signal it is 128 and the number of that, as a shell has it.
	Code int
	// Signal is what ended it, or nil.
	Signal os.Signal
}

// NotStarted is when the command couldn't be started.
type NotStarted struct{ Err error }

func (e *NotStarted) Error() string { return e.Err.Error() }
func (e *NotStarted) Unwrap() error { return e.Err }

// Run runs the command, and returns when it has ended.
func Run(c *Command) (End, error) {
	if c.Copy != nil {
		c.Copy = &together{w: c.Copy}
		if end, done, err := c.inTerminal(); done {
			return end, err
		}
	}
	cmd := &exec.Cmd{Path: c.Path, Args: c.Args, Stdin: c.Stdin, Stdout: c.Stdout, Stderr: c.Stderr}
	if c.Copy != nil {
		cmd.Stdout, cmd.Stderr = both(c.Stdout, c.Copy), both(c.Stderr, c.Copy)
	}
	if err := cmd.Start(); err != nil {
		return End{}, &NotStarted{err}
	}
	return c.wait(cmd)
}

// wait waits for a command that has started, and passes signals on to it.
func (c *Command) wait(cmd *exec.Cmd) (End, error) {
	over := make(chan struct{})
	defer close(over)
	go func() {
		for {
			select {
			case <-over:
				return
			case s := <-c.Signals:
				if !fromTerminal(s) {
					_ = cmd.Process.Signal(s)
				}
			}
		}
	}()
	err := cmd.Wait()
	var ended *exec.ExitError
	if err != nil && !errors.As(err, &ended) && cmd.ProcessState == nil {
		return End{}, err
	}
	// What we couldn't write any more isn't the fault of the command.
	return endOf(cmd.ProcessState), nil
}

// both writes to the first, and keeps a copy. When the first is gone, as with | head, that
// is said to the command, by not reading on.
func both(to io.Writer, copied io.Writer) io.Writer { return io.MultiWriter(to, copied) }

// together lets two streams go into one copy.
type together struct {
	mu sync.Mutex
	w  io.Writer
}

func (t *together) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, _ = t.w.Write(p)
	return len(p), nil
}

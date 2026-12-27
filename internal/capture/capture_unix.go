//go:build unix

package capture

import (
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// fromTerminal is whether the terminal gives a signal to the command as well as to us.
func fromTerminal(s os.Signal) bool { return s == syscall.SIGINT || s == syscall.SIGQUIT }

func endOf(p *os.ProcessState) End {
	if w, ok := p.Sys().(syscall.WaitStatus); ok && w.Signaled() {
		return End{Code: 128 + int(w.Signal()), Signal: w.Signal()}
	}
	return End{Code: p.ExitCode()}
}

// inTerminal runs the command with a terminal of its own to write to, if ours is one. It
// stays in our session and keeps our terminal for reading, so Ctrl C, Ctrl Z and asking for a
// password work as they did.
func (c *Command) inTerminal() (End, bool, error) {
	out, err := term.IsTerminal(int(c.Stdout.Fd())), term.IsTerminal(int(c.Stderr.Fd()))
	if !out && !err {
		return End{}, false, nil
	}
	ours := c.Stdout
	if !out {
		ours = c.Stderr
	}
	master, slave, openErr := pty.Open()
	if openErr != nil {
		// Without one it still runs, but without colours.
		return End{}, false, nil
	}
	defer master.Close()
	// What the command writes comes out as it is: our terminal does the rest.
	_, _ = term.MakeRaw(int(slave.Fd()))
	_ = pty.InheritSize(ours, master)

	cmd := &exec.Cmd{Path: c.Path, Args: c.Args, Stdin: c.Stdin, Stdout: both(c.Stdout, c.Copy), Stderr: both(c.Stderr, c.Copy)}
	if out {
		cmd.Stdout = slave
	}
	if err {
		cmd.Stderr = slave
	}
	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		return End{}, true, &NotStarted{err}
	}
	_ = slave.Close()

	resized := make(chan os.Signal, 1)
	signal.Notify(resized, syscall.SIGWINCH)
	defer func() {
		signal.Stop(resized)
		close(resized)
	}()
	go func() {
		for range resized {
			_ = pty.InheritSize(ours, master)
		}
	}()
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		// It ends with an error when nobody has the other side open any more. When our terminal is
		// gone instead, closing this one tells the command.
		_, _ = io.Copy(both(ours, c.Copy), master)
		_ = master.Close()
	}()
	end, waitErr := c.wait(cmd)
	<-copied
	return end, true, waitErr
}

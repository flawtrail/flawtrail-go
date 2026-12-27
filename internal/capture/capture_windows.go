package capture

import (
	"io"
	"os"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fromTerminal: a console gives everything it has to all programs in it, and there is no other
// way to send something.
func fromTerminal(os.Signal) bool { return true }

func endOf(p *os.ProcessState) End { return End{Code: p.ExitCode()} }

// inTerminal runs the command in a console of its own, if we are in one, and passes on what is
// written and typed.
func (c *Command) inTerminal() (End, bool, error) {
	var modes [3]uint32
	files := [3]*os.File{c.Stdin, c.Stdout, c.Stderr}
	for i, f := range files {
		if windows.GetConsoleMode(windows.Handle(f.Fd()), &modes[i]) != nil {
			// Something comes from a file or goes to one. A command can't have half a console.
			return End{}, false, nil
		}
	}
	in, out := windows.Handle(c.Stdin.Fd()), windows.Handle(c.Stdout.Fd())
	restore := func() {
		_ = windows.SetConsoleMode(in, modes[0])
		_ = windows.SetConsoleMode(out, modes[1])
	}
	const raw = windows.ENABLE_VIRTUAL_TERMINAL_INPUT
	if windows.SetConsoleMode(out, modes[1]|windows.ENABLE_PROCESSED_OUTPUT|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING|windows.DISABLE_NEWLINE_AUTO_RETURN) != nil || windows.SetConsoleMode(in, raw) != nil {
		// A console from before Windows 10. It still runs, but without colours.
		restore()
		return End{}, false, nil
	}
	defer restore()

	con, err := NewConsole(sizeOf(out), windows.PSEUDOCONSOLE_INHERIT_CURSOR)
	if err != nil {
		restore()
		return End{}, false, nil
	}
	process, err := con.Start(c.Path, c.Args)
	if err != nil {
		con.Close()
		return End{}, true, &NotStarted{err}
	}
	defer windows.CloseHandle(process)

	copied := make(chan struct{})
	go func() {
		defer close(copied)
		_, _ = io.Copy(both(c.Stdout, c.Copy), con.Out)
		// When our console is gone, somebody still has to read, or the other never closes.
		_, _ = io.Copy(io.Discard, con.Out)
	}()
	over, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return End{}, true, err
	}
	go typed(in, over, con.In)
	go func() {
		// A console says nothing when its size changes, unless somebody reads its events.
		for size := sizeOf(out); ; {
			if e, _ := windows.WaitForSingleObject(over, 250); e != uint32(windows.WAIT_TIMEOUT) {
				return
			}
			if now := sizeOf(out); now != size {
				size = now
				_ = windows.ResizePseudoConsole(con.handle, size)
			}
		}
	}()

	var code uint32
	if _, err := windows.WaitForSingleObject(process, windows.INFINITE); err != nil {
		return End{}, true, err
	}
	err = windows.GetExitCodeProcess(process, &code)
	_ = windows.SetEvent(over)
	con.Close()
	select {
	case <-copied:
	case <-time.After(5 * time.Second):
		// Something that it left behind still has the pipe.
	}
	return End{Code: int(code)}, true, err
}

func sizeOf(out windows.Handle) windows.Coord {
	var info windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(out, &info) != nil {
		return windows.Coord{X: 80, Y: 25}
	}
	return windows.Coord{X: info.Window.Right - info.Window.Left + 1, Y: info.Window.Bottom - info.Window.Top + 1}
}

// typed passes on what is typed, until the event over.
func typed(in, over windows.Handle, to io.Writer) {
	buffer := make([]uint16, 1024)
	var half rune
	for {
		e, err := windows.WaitForMultipleObjects([]windows.Handle{over, in}, false, windows.INFINITE)
		if err != nil || e != windows.WAIT_OBJECT_0+1 {
			return
		}
		var n uint32
		if windows.ReadConsole(in, &buffer[0], uint32(len(buffer)), &n, nil) != nil {
			return
		}
		var text []byte
		for _, u := range buffer[:n] {
			r := rune(u)
			switch {
			case half != 0:
				r, half = utf16.DecodeRune(half, r), 0
			case utf16.IsSurrogate(r):
				half = r
				continue
			}
			text = utf8.AppendRune(text, r)
		}
		if _, err := to.Write(text); err != nil {
			return
		}
	}
}

// Console is one that programs can be in, without a window: a ConPTY.
type Console struct {
	handle windows.Handle
	// In is what is typed, Out what is shown.
	In, Out *os.File
}

// NewConsole makes a console of a size.
func NewConsole(size windows.Coord, flags uint32) (*Console, error) {
	var inRead, inWrite, outRead, outWrite windows.Handle
	if err := windows.CreatePipe(&inRead, &inWrite, nil, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&outRead, &outWrite, nil, 0); err != nil {
		_ = windows.CloseHandle(inRead)
		_ = windows.CloseHandle(inWrite)
		return nil, err
	}
	var handle windows.Handle
	err := windows.CreatePseudoConsole(size, inRead, outWrite, flags, &handle)
	// It has its own copies.
	_ = windows.CloseHandle(inRead)
	_ = windows.CloseHandle(outWrite)
	c := &Console{handle: handle, In: os.NewFile(uintptr(inWrite), "input"), Out: os.NewFile(uintptr(outRead), "output")}
	if err != nil {
		_ = c.In.Close()
		_ = c.Out.Close()
		return nil, err
	}
	return c, nil
}

// Close ends the console, and what is still running in it. What was shown can still be read.
func (c *Console) Close() {
	windows.ClosePseudoConsole(c.handle)
	_ = c.In.Close()
}

// Start starts a program in it, and returns the process.
func (c *Console) Start(path string, args []string) (windows.Handle, error) {
	list, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return 0, err
	}
	defer list.Delete()
	// The handle itself is the value here, not a pointer to it.
	if err := list.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&c.handle)), unsafe.Sizeof(c.handle)); err != nil {
		return 0, err
	}
	info := windows.StartupInfoEx{ProcThreadAttributeList: list.List()}
	info.Cb = uint32(unsafe.Sizeof(info))
	// With no handles: otherwise the program would get ours, and write past the console.
	info.Flags = windows.STARTF_USESTDHANDLES
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	line, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(args))
	if err != nil {
		return 0, err
	}
	var process windows.ProcessInformation
	if err := windows.CreateProcess(name, line, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT, nil, nil, &info.StartupInfo, &process); err != nil {
		return 0, &os.PathError{Op: "start", Path: path, Err: err}
	}
	_ = windows.CloseHandle(process.Thread)
	return process.Process, nil
}

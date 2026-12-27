package testterm

import (
	"testing"

	"golang.org/x/sys/windows"

	"github.com/flawtrail/flawtrail-go/internal/capture"
)

var setHandler = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")

// Start runs a program in a terminal of 100 by 30.
func Start(t *testing.T, path string, args ...string) *Terminal {
	t.Helper()
	// A program that was started in a group of its own, as CI does with ours, ignores Ctrl C, and
	// so do those that it starts. In a terminal none does.
	_, _, _ = setHandler.Call(0, 0)
	con, err := capture.NewConsole(windows.Coord{X: 100, Y: 30}, 0)
	if err != nil {
		t.Fatal(err)
	}
	process, err := con.Start(path, append([]string{path}, args...))
	if err != nil {
		t.Fatal(err)
	}
	out := &Terminal{t: t, in: con.In}
	read := make(chan struct{})
	go func() { out.read(con.Out); close(read) }()
	out.wait = func() int {
		_, _ = windows.WaitForSingleObject(process, windows.INFINITE)
		var code uint32
		_ = windows.GetExitCodeProcess(process, &code)
		con.Close()
		<-read
		return int(code)
	}
	t.Cleanup(func() { _ = windows.TerminateProcess(process, 1); _ = windows.CloseHandle(process) })
	return out
}

package lockfile

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "lock")
	unlock, err := Lock(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer cancel()
	if _, err := Lock(ctx, path); !errors.Is(err, context.DeadlineExceeded) {
		t.Error("two have it:", err)
	}
	unlock()
	var in, n atomic.Int32
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			unlock, err := Lock(t.Context(), path)
			if err != nil {
				t.Error(err)
				return
			}
			defer unlock()
			if in.Add(1) != 1 {
				t.Error("two are in")
			}
			time.Sleep(time.Millisecond)
			in.Add(-1)
			n.Add(1)
		})
	}
	wait.Wait()
	if n.Load() != 8 {
		t.Error(n.Load())
	}
}

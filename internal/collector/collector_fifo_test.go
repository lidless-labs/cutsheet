//go:build unix

package collector

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A config file swapped for a FIFO after the path check must fail closed
// instead of blocking the fetch until a writer appears.
func TestFileFetchRejectsFIFOSwappedAfterCheck(t *testing.T) {
	root := t.TempDir()
	cfgPath := filepath.Join(root, "router.cfg")
	if err := os.WriteFile(cfgPath, []byte("hostname gw1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SetFileCollectorRoot(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetFileCollectorRoot("") })
	testHookBeforeRootOpen = func() {
		if err := os.Remove(cfgPath); err != nil {
			t.Error(err)
		}
		if err := syscall.Mkfifo(cfgPath, 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { testHookBeforeRootOpen = nil })

	done := make(chan error, 1)
	go func() {
		_, err := (&fileCollector{path: "router.cfg"}).Fetch(context.Background())
		done <- err
	}()
	select {
	case err := <-done:
		var pathErr *FilePathError
		if !errors.As(err, &pathErr) {
			t.Fatalf("Fetch error = %v, want a FilePathError", err)
		}
	case <-time.After(2 * time.Second):
		// Unblock the open so the goroutine can exit.
		if f, err := os.OpenFile(cfgPath, os.O_WRONLY, 0); err == nil {
			f.Close()
		}
		t.Fatal("Fetch blocked opening a FIFO")
	}
}

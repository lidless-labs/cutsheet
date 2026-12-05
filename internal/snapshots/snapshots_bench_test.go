package snapshots

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func BenchmarkSaveUnchanged(b *testing.B) {
	const deviceCount = 50
	const commitCount = 10_000
	const busyDevices = 3

	store, err := Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	quiet := []byte("hostname quiet\n")
	first, err := store.Save("quiet", quiet)
	if err != nil {
		b.Fatal(err)
	}
	if err := store.MarkProcessed("quiet", first.CommitHash); err != nil {
		b.Fatal(err)
	}

	// Build identical Git history regardless of the Save implementation.
	wt, err := store.repo.Worktree()
	if err != nil {
		b.Fatal(err)
	}
	for i := 1; i < commitCount; i++ {
		device := i
		if i >= deviceCount {
			device = 1 + i%busyDevices
		}
		id := fmt.Sprintf("device-%02d", device)
		path := devicePath(id)
		fullPath := filepath.Join(store.dir, filepath.FromSlash(path))
		if i < deviceCount {
			if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
				b.Fatal(err)
			}
		}
		content := fmt.Appendf(nil, "hostname %s\n! revision %d\n", id, i)
		if err := os.WriteFile(fullPath, content, 0o600); err != nil {
			b.Fatal(err)
		}
		if _, err := wt.Add(path); err != nil {
			b.Fatal(err)
		}
		if _, err := wt.Commit("snapshot: "+id, &git.CommitOptions{
			Author: &object.Signature{Name: authorName, Email: authorEmail, When: time.Unix(int64(i), 0)},
		}); err != nil {
			b.Fatal(err)
		}
	}

	// Measure steady-state polls after a successful lookup.
	if result, err := store.Save("quiet", quiet); err != nil || result.Changed || result.CommitHash != first.CommitHash {
		b.Fatalf("warm-up Save = %+v, %v, want unchanged at %s", result, err, first.CommitHash)
	}
	b.ResetTimer()
	for b.Loop() {
		result, err := store.Save("quiet", quiet)
		if err != nil || result.Changed || result.CommitHash != first.CommitHash {
			b.Fatalf("Save = %+v, %v, want unchanged at %s", result, err, first.CommitHash)
		}
	}
}

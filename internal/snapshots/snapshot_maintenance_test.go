package snapshots

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveRepairsLatestCommitSidecar(t *testing.T) {
	for _, scenario := range []string{"older commit", "corrupt JSON", "older commit with same blob"} {
		t.Run(scenario, func(t *testing.T) {
			store := openTestStore(t)
			const device = "quiet"
			oldContent := []byte("hostname quiet\n")
			newContent := []byte("hostname quiet-updated\n")
			first, err := store.Save(device, oldContent)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.MarkProcessed(device, first.CommitHash); err != nil {
				t.Fatal(err)
			}
			sidecar := filepath.Join(store.dir, "devices", device, ".latest-commit")
			stale, err := os.ReadFile(sidecar)
			if err != nil {
				t.Fatal(err)
			}

			latest, err := store.Save(device, newContent)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "older commit with same blob" {
				newContent = oldContent
				latest, err = store.Save(device, newContent)
				if err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "corrupt JSON" {
				stale = []byte("{bad json")
			}
			if err := os.WriteFile(sidecar, stale, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(sidecar, 0o644); err != nil {
				t.Fatal(err)
			}

			reopened, err := Open(store.dir)
			if err != nil {
				t.Fatal(err)
			}
			retry, err := reopened.Save(device, newContent)
			if err != nil {
				t.Fatal(err)
			}
			if !retry.Changed || retry.CommitHash != latest.CommitHash || retry.PrevCommitHash != first.CommitHash {
				t.Fatalf("retry Save = %+v, want pending %s after %s", retry, latest.CommitHash, first.CommitHash)
			}
			repaired, err := os.ReadFile(sidecar)
			if err != nil {
				t.Fatal(err)
			}
			if string(repaired) == string(stale) {
				t.Fatal("Save did not repair latest-commit sidecar")
			}
			info, err := os.Stat(sidecar)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("latest-commit sidecar mode = %o, want 600", info.Mode().Perm())
			}
			wt, err := reopened.repo.Worktree()
			if err != nil {
				t.Fatal(err)
			}
			status, err := wt.Status()
			if err != nil {
				t.Fatal(err)
			}
			if !status.IsUntracked("devices/" + device + "/.latest-commit") {
				t.Fatal("latest-commit sidecar is tracked")
			}
			if err := reopened.MarkProcessed(device, latest.CommitHash); err != nil {
				t.Fatal(err)
			}
			unchanged, err := reopened.Save(device, newContent)
			if err != nil || unchanged.Changed || unchanged.CommitHash != latest.CommitHash {
				t.Fatalf("processed Save = %+v, %v, want unchanged at %s", unchanged, err, latest.CommitHash)
			}
			if scenario == "older commit" {
				if err := os.WriteFile(sidecar, stale, 0o600); err != nil {
					t.Fatal(err)
				}
				changed, err := reopened.Save(device, oldContent)
				if err != nil || !changed.Changed || changed.PrevCommitHash != latest.CommitHash || changed.CommitHash == first.CommitHash {
					t.Fatalf("Save of stale blob = %+v, %v, want new commit after %s", changed, err, latest.CommitHash)
				}
			}
		})
	}
}

func TestSavePacksLooseObjectsWithoutLosingHistory(t *testing.T) {
	store := openTestStore(t)
	const device = "gw1"
	const commitCount = 1_000
	hashes := make([]string, commitCount)
	for i := range hashes {
		content := fmt.Appendf(nil, "hostname gw1\n! revision %d\n", i)
		result, err := store.Save(device, content)
		if err != nil {
			t.Fatalf("Save %d: %v", i, err)
		}
		hashes[i] = result.CommitHash
	}
	packs, err := filepath.Glob(filepath.Join(store.dir, ".git", "objects", "pack", "*.pack"))
	if err != nil {
		t.Fatal(err)
	}
	if len(packs) < 2 {
		t.Fatalf("found %d packs after %d commits, want at least two", len(packs), commitCount)
	}
	looseCommit := filepath.Join(store.dir, ".git", "objects", hashes[0][:2], hashes[0][2:])
	if _, err := os.Stat(looseCommit); !os.IsNotExist(err) {
		t.Fatalf("stat packed first commit: %v, want no loose copy", err)
	}
	reopened, err := Open(store.dir)
	if err != nil {
		t.Fatal(err)
	}
	for i, hash := range hashes {
		want := fmt.Sprintf("hostname gw1\n! revision %d\n", i)
		got, err := reopened.GetAt(device, hash)
		if err != nil || string(got) != want {
			t.Fatalf("GetAt %d = %q, %v, want %q", i, got, err, want)
		}
	}
}

func TestPackLooseObjectsBoundsEachPack(t *testing.T) {
	store := openTestStore(t)
	for i := 0; i < 40; i++ {
		if _, err := store.Save("gw1", fmt.Appendf(nil, "hostname gw1\n! revision %d\n", i)); err != nil {
			t.Fatal(err)
		}
	}
	countLoose := func() int {
		matches, err := filepath.Glob(filepath.Join(store.dir, ".git", "objects", "[0-9a-f][0-9a-f]", "*"))
		if err != nil {
			t.Fatal(err)
		}
		return len(matches)
	}
	before := countLoose()
	old := maxObjectsPerPack
	maxObjectsPerPack = 25
	t.Cleanup(func() { maxObjectsPerPack = old })
	store.mu.Lock()
	more, err := store.packLooseObjects()
	store.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if !more {
		t.Error("packLooseObjects reported no backlog with loose objects left")
	}
	if after := countLoose(); after != before-25 {
		t.Fatalf("loose objects %d -> %d, want exactly 25 packed", before, after)
	}
	reopened, err := Open(store.dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reopened.Get("gw1"); err != nil || string(got) != "hostname gw1\n! revision 39\n" {
		t.Fatalf("Get after bounded pack = %q, %v", got, err)
	}
}

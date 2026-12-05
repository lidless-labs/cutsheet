package snapshots

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage/filesystem"
)

type latestCommitSidecar struct {
	CommitHash   string `json:"commit_hash"`
	BlobHash     string `json:"blob_hash"`
	ObservedHead string `json:"observed_head"`
}

// latestCommitPath is next to the processing cursor and is never staged.
func (s *SnapshotStore) latestCommitPath(path string) string {
	return filepath.Join(s.dir, filepath.Dir(filepath.FromSlash(path)), ".latest-commit")
}

// snapshotHead drops in-memory validation if HEAD moved outside this store.
// When Save advances HEAD itself, it knows which device's entry to update.
func (s *SnapshotStore) snapshotHead() (*plumbing.Reference, error) {
	head, err := s.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		clear(s.latestCommits)
		s.observedHead = plumbing.ZeroHash
	}
	if err != nil {
		return nil, err
	}
	if head.Hash() != s.observedHead {
		clear(s.latestCommits)
		s.observedHead = head.Hash()
	}
	return head, nil
}

// lastCommitFor returns the hash of the most recent commit that touched path,
// or "" if no commit has.
func (s *SnapshotStore) lastCommitFor(path string) (string, error) {
	head, err := s.snapshotHead()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return "", nil // empty repository
	}
	if err != nil {
		return "", err
	}
	if hash := s.readLatestCommit(path, head.Hash()); hash != "" {
		s.latestCommits[path] = hash
		return hash, nil
	}

	iter, err := s.repo.Log(&git.LogOptions{From: head.Hash(), FileName: &path})
	if err != nil {
		return "", err
	}
	defer iter.Close()
	commit, err := iter.Next()
	if errors.Is(err, io.EOF) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if entry, err := snapshotTreeEntry(commit, path); err == nil {
		s.cacheLatestCommit(path, head.Hash(), commit.Hash, entry.Hash)
	}
	return commit.Hash.String(), nil
}

func (s *SnapshotStore) readLatestCommit(path string, headHash plumbing.Hash) string {
	data, err := os.ReadFile(s.latestCommitPath(path))
	if err != nil {
		return ""
	}
	var cached latestCommitSidecar
	if err := json.Unmarshal(data, &cached); err != nil || !plumbing.IsHash(cached.CommitHash) {
		return ""
	}
	// A config can change and then revert to the same blob. Check that the
	// lookup was made at this HEAD or has stayed valid through our own Saves.
	if known, ok := s.latestCommits[path]; ok {
		if cached.CommitHash != known {
			return ""
		}
	} else if cached.ObservedHead != headHash.String() {
		return ""
	}
	commit, err := s.repo.CommitObject(plumbing.NewHash(cached.CommitHash))
	if err != nil {
		return ""
	}
	entry, err := snapshotTreeEntry(commit, path)
	if err != nil || entry.Hash.String() != cached.BlobHash {
		return ""
	}
	head, err := s.repo.CommitObject(headHash)
	if err != nil {
		return ""
	}
	headEntry, err := snapshotTreeEntry(head, path)
	if err != nil || *headEntry != *entry {
		return ""
	}
	return cached.CommitHash
}

func snapshotTreeEntry(commit *object.Commit, path string) (*object.TreeEntry, error) {
	tree, err := commit.Tree()
	if err != nil {
		return nil, err
	}
	return tree.FindEntry(path)
}

func (s *SnapshotStore) cacheLatestCommit(path string, head, commit, blob plumbing.Hash) {
	cached := latestCommitSidecar{CommitHash: commit.String(), BlobHash: blob.String(), ObservedHead: head.String()}
	s.latestCommits[path] = cached.CommitHash
	if data, err := json.Marshal(cached); err == nil {
		// Git and the processing cursor remain authoritative if this write fails.
		_ = writeFileAtomic(s.latestCommitPath(path), data, 0o600)
	}
}

const commitsPerPack = 500

// maxObjectsPerPack bounds the work done under the store lock. A store
// upgraded from a version that never packed can hold tens of thousands of
// loose objects; they are packed in bounded batches instead of one long
// stall. A var so tests can lower it.
var maxObjectsPerPack = 5000

// packWindow matches go-git's default delta window. Snapshots of one device
// differ by a few lines, so delta chains shrink packs considerably.
const packWindow = 10

// retryAfterBacklog makes the next pack run after a few more commits when a
// batch hit maxObjectsPerPack, so a backlog drains instead of growing.
const retryAfterBacklog = 10

func (s *SnapshotStore) maybePack() {
	s.commitsSincePack++
	if s.commitsSincePack < commitsPerPack {
		return
	}
	s.commitsSincePack = 0
	more, err := s.packLooseObjects()
	if err != nil {
		slog.Warn("snapshot object packing failed", "error", err)
		return
	}
	if more {
		s.commitsSincePack = commitsPerPack - retryAfterBacklog
	}
}

// packLooseObjects packs up to maxObjectsPerPack loose objects and reports
// whether more loose objects remain. The caller holds s.mu.
func (s *SnapshotStore) packLooseObjects() (bool, error) {
	storage, ok := s.repo.Storer.(*filesystem.Storage)
	if !ok {
		return false, git.ErrPackedObjectsNotSupported
	}

	var hashes []plumbing.Hash
	more := false
	if err := storage.ForEachObjectHash(func(hash plumbing.Hash) error {
		if len(hashes) == maxObjectsPerPack {
			more = true
			return storer.ErrStop
		}
		hashes = append(hashes, hash)
		return nil
	}); err != nil || len(hashes) == 0 {
		return false, err
	}

	writer, err := storage.PackfileWriter()
	if err != nil {
		return false, err
	}
	plumbing.HashesSort(hashes)
	packHash, err := packfile.NewEncoder(writer, storage, false).Encode(hashes, packWindow)
	if err := errors.Join(err, writer.Close()); err != nil {
		return false, err
	}

	// Publish and sync the pack and index before deleting any loose copies.
	// Pack only loose objects to avoid rewriting the entire history each time.
	packDir := filepath.Join(storage.Filesystem().Root(), "objects", "pack")
	packBase := filepath.Join(packDir, "pack-"+packHash.String())
	for _, path := range []string{packBase + ".pack", packBase + ".idx", packDir} {
		file, err := os.Open(path)
		if err != nil {
			return false, err
		}
		if err := errors.Join(file.Sync(), file.Close()); err != nil {
			return false, err
		}
	}
	for _, hash := range hashes {
		if err := storage.DeleteLooseObject(hash); err != nil {
			return false, err
		}
	}
	return more, nil
}

// Package collector fetches device configurations. Collectors are read-only
// by design: Cutsheet never writes to a device. v1 ships "file" (fixtures and
// demo mode), "unifi" (UniFi Network controller API), "ssh" (generic command
// runner with vendor presets), and "eero" (unofficial eero cloud API).
package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/lidless-labs/cutsheet/internal/secrets"
)

// Collector fetches the current configuration of one device.
type Collector interface {
	Fetch(ctx context.Context) ([]byte, error)
}

// factory builds a collector from its JSON config. The secrets box may be nil
// (e.g. config validation at device-add time); collectors that hold encrypted
// credentials defer decryption to Fetch and fail there if no box is available.
type factory func(configJSON []byte, box *secrets.Box) (Collector, error)

// factories maps collector type names to constructors. New collector types
// slot in here.
var factories = map[string]factory{
	"file":  newFileCollector,
	"unifi": newUnifiCollector,
	"ssh":   newSSHCollector,
	"eero":  newEeroCollector,
}

// sensitiveFields lists, per collector type, the top-level string fields in
// the collector config that hold credentials and must be encrypted at rest.
var sensitiveFields = map[string][]string{
	"unifi": {"password"},
	"ssh":   {"password", "private_key"},
	"eero":  {"session_token"},
}

// SensitiveFields returns a copy of the collector type's top-level config
// fields that hold credentials. Callers use this to keep API redaction and
// PATCH merge behavior aligned with the encryption boundary.
func SensitiveFields(collectorType string) []string {
	fields := sensitiveFields[collectorType]
	out := make([]string, len(fields))
	copy(out, fields)
	return out
}

// New builds a collector of the given type from its JSON config. box supplies
// decryption for encrypted credential fields and may be nil for
// validation-only construction.
func New(collectorType string, configJSON []byte, box *secrets.Box) (Collector, error) {
	f, ok := factories[collectorType]
	if !ok {
		return nil, fmt.Errorf("unknown collector type %q", collectorType)
	}
	return f(configJSON, box)
}

// SameTarget compares the connection and device selection settings interpreted
// by the collectors. Invalid configs cannot reuse a stored credential.
func SameTarget(collectorType string, before, after []byte) bool {
	old, err := New(collectorType, before, nil)
	if err != nil {
		return false
	}
	next, err := New(collectorType, after, nil)
	if err != nil {
		return false
	}
	switch old := old.(type) {
	case *sshCollector:
		// The command is part of the target: a stored credential must not
		// run a different command on the device.
		a, b := old.cfg, next.(*sshCollector).cfg
		return old.command == next.(*sshCollector).command &&
			a.Host == b.Host && a.Port == b.Port && a.Username == b.Username &&
			a.HostKey == b.HostKey && a.InsecureIgnoreHostKey == b.InsecureIgnoreHostKey
	case *unifiCollector:
		a, b := old.cfg, next.(*unifiCollector).cfg
		a.Password, b.Password = "", ""
		return reflect.DeepEqual(a, b)
	case *eeroCollector:
		a, b := old.cfg, next.(*eeroCollector).cfg
		a.SessionToken, b.SessionToken = "", ""
		return a == b
	case *fileCollector:
		return old.path == next.(*fileCollector).path
	default:
		return false
	}
}

const maxConfigBytes = 32 << 20

var errConfigTooLarge = errors.New("collector output exceeds 32 MiB")

func readConfig(r io.Reader) ([]byte, error) {
	content, err := io.ReadAll(io.LimitReader(r, maxConfigBytes+1))
	if len(content) > maxConfigBytes {
		return nil, errConfigTooLarge
	}
	if err != nil {
		return nil, err
	}
	return content, nil
}

// NeedsSecrets reports whether the collector type carries credential fields
// that are encrypted at rest.
func NeedsSecrets(collectorType string) bool {
	return len(sensitiveFields[collectorType]) > 0
}

// EncryptConfig returns configJSON with the collector type's sensitive fields
// encrypted via box. Already-encrypted and empty fields pass through; types
// without sensitive fields return the input unchanged byte for byte.
func EncryptConfig(collectorType string, configJSON []byte, box *secrets.Box) ([]byte, error) {
	fields := sensitiveFields[collectorType]
	if len(fields) == 0 {
		return configJSON, nil
	}
	var cfg map[string]any
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s collector config: %w", collectorType, err)
	}
	for _, field := range fields {
		value, ok := cfg[field].(string)
		if !ok || value == "" || secrets.IsEncrypted(value) {
			continue
		}
		enc, err := box.Encrypt([]byte(value))
		if err != nil {
			return nil, fmt.Errorf("encrypt %s config field %q: %w", collectorType, field, err)
		}
		cfg[field] = enc
	}
	out, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal %s collector config: %w", collectorType, err)
	}
	return out, nil
}

// decryptIfNeeded returns the plaintext of value, decrypting enc:v1: values
// via box. Plaintext values pass through so dev/test setups keep working.
func decryptIfNeeded(value, field string, box *secrets.Box) (string, error) {
	if !secrets.IsEncrypted(value) {
		return value, nil
	}
	if box == nil {
		return "", fmt.Errorf("field %q is encrypted but no secret key is available", field)
	}
	plaintext, err := box.Decrypt(value)
	if err != nil {
		return "", fmt.Errorf("decrypt field %q: %w", field, err)
	}
	return string(plaintext), nil
}

// fileCollector reads a config from a local file. Used for fixture-driven
// tests and the zero-hardware demo mode.
type fileCollector struct {
	path string
}

// fileCollectorRoot is configured by serve before starting any collectors.
var fileCollectorRoot atomic.Pointer[string]

// SetFileCollectorRoot sets the root used for runtime file reads and returns
// the resolved absolute path for API validation.
func SetFileCollectorRoot(path string) (string, error) {
	if path == "" {
		fileCollectorRoot.Store(nil)
		return "", nil
	}
	root, err := resolvedAbsPath(path)
	if err != nil {
		return "", fmt.Errorf("resolve file collector root: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return "", fmt.Errorf("stat file collector root: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("file collector root must be a directory")
	}
	fileCollectorRoot.Store(&root)
	return root, nil
}

// NormalizeFileConfig checks a file device config against the operator's
// file root before an API write and returns it with the path stored as the
// resolved absolute path, so a later root change cannot retarget it.
func NormalizeFileConfig(configJSON []byte, root string) (string, error) {
	if root == "" {
		return "", errors.New("file devices require --file-collector-root")
	}
	c, err := newFileCollector(configJSON, nil)
	if err != nil {
		return "", err
	}
	resolvedRoot, err := resolvedAbsPath(root)
	if err != nil {
		return "", fmt.Errorf("resolve file collector root: %w", err)
	}
	rel, err := pathWithinRoot(resolvedRoot, c.(*fileCollector).path)
	if err != nil {
		return "", err
	}
	var cfg map[string]any
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return "", err
	}
	cfg["path"] = filepath.Join(resolvedRoot, rel)
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func resolvedAbsPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Abs(resolved)
}

// errFilePath is the only message a file path failure shows. One message for
// every failure keeps API callers from probing which server paths exist.
var errFilePath = errors.New("file collector path must name a readable regular file inside the configured root")

// FilePathError reports a rejected file collector path. Error returns the
// generic message for API responses. Cause holds the detail for server logs.
type FilePathError struct {
	Cause error
}

func (e *FilePathError) Error() string { return errFilePath.Error() }
func (e *FilePathError) Unwrap() error { return e.Cause }

func pathWithinRoot(root, path string) (string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	resolved, err := resolvedAbsPath(path)
	if err != nil {
		return "", &FilePathError{Cause: err}
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", &FilePathError{Cause: fmt.Errorf("%s is outside %s", resolved, root)}
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", &FilePathError{Cause: err}
	}
	if !info.Mode().IsRegular() {
		return "", &FilePathError{Cause: fmt.Errorf("%s is not a regular file", resolved)}
	}
	return rel, nil
}

// testHookBeforeRootOpen runs between the path check and the open in Fetch.
var testHookBeforeRootOpen func()

func newFileCollector(configJSON []byte, _ *secrets.Box) (Collector, error) {
	var cfg struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(configJSON, &cfg); err != nil {
		return nil, fmt.Errorf("parse file collector config: %w", err)
	}
	if cfg.Path == "" {
		return nil, fmt.Errorf("file collector config: %q is required", "path")
	}
	return &fileCollector{path: cfg.Path}, nil
}

func (c *fileCollector) Fetch(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var file *os.File
	var err error
	if root := fileCollectorRoot.Load(); root != nil {
		rel, err := pathWithinRoot(*root, c.path)
		if err != nil {
			// The stored path already passed this check when it was saved,
			// so the operator gets the detail in logs and snapshot errors.
			var pathErr *FilePathError
			if errors.As(err, &pathErr) {
				return nil, fmt.Errorf("file collector path %q: %w (%v)", c.path, err, pathErr.Cause)
			}
			return nil, err
		}
		if testHookBeforeRootOpen != nil {
			testHookBeforeRootOpen()
		}
		// Open within the root so a symlink below the root that changes
		// after resolution cannot escape it. Replacing the root directory
		// itself needs write access to its parent, which SECURITY.md treats
		// as out of scope.
		dir, err := os.OpenRoot(*root)
		if err != nil {
			return nil, fmt.Errorf("open file collector root: %w", err)
		}
		defer dir.Close()
		// O_NONBLOCK keeps a FIFO swapped in after the check from blocking
		// the open, so the regular-file re-check below can reject it. It has
		// no effect on regular files.
		file, err = dir.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, fmt.Errorf("open config file: %w", err)
		}
		if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
			file.Close()
			return nil, &FilePathError{Cause: fmt.Errorf("%s changed to a non-regular file after the path check", rel)}
		}
	} else {
		file, err = os.Open(c.path)
		if err != nil {
			return nil, fmt.Errorf("open config file: %w", err)
		}
	}
	defer file.Close()
	content, err := readConfig(file)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return content, nil
}

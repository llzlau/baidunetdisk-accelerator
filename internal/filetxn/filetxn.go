// Package filetxn provides snapshot, backup, atomic replacement and exact
// text-block operations used to safely modify files outside the program.
package filetxn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Snapshot records a file's original state before this program modifies it.
type Snapshot struct {
	Path   string
	Exists bool
	Data   []byte
	Mode   os.FileMode
	UID    int
	GID    int
	SHA256 string
}

// Hash returns the hex-encoded SHA-256 digest of data.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Take reads path and records everything needed to restore it later. A missing
// file is not an error; it yields a snapshot with Exists=false.
func Take(path string) (*Snapshot, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Snapshot{Path: path, UID: -1, GID: -1}, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	uid, gid := fileOwner(info)
	return &Snapshot{
		Path:   path,
		Exists: true,
		Data:   data,
		Mode:   info.Mode().Perm(),
		UID:    uid,
		GID:    gid,
		SHA256: Hash(data),
	}, nil
}

// WriteBackup writes the snapshot to backupPath atomically and verifies the
// copied bytes. If the original did not exist, any stale backup is removed.
func (s *Snapshot) WriteBackup(backupPath string) error {
	if !s.Exists {
		if err := os.Remove(backupPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := AtomicReplace(backupPath, s.Data, s.Mode, s.UID, s.GID); err != nil {
		return err
	}
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return err
	}
	if got := Hash(data); got != s.SHA256 {
		return fmt.Errorf("备份校验失败：%s 期望 %s，实际 %s", backupPath, s.SHA256, got)
	}
	return nil
}

// Verify reports whether path currently has the expected SHA-256 digest.
func Verify(path, want string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if got := Hash(data); got != want {
		return fmt.Errorf("文件校验失败：%s 期望 %s，实际 %s", path, want, got)
	}
	return nil
}

// Restore replaces path with the snapshot contents. A missing original file is
// removed. The original mode and owner are preserved where the platform allows.
func (s *Snapshot) Restore() error {
	if !s.Exists {
		if err := os.Remove(s.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := AtomicReplace(s.Path, s.Data, s.Mode, s.UID, s.GID); err != nil {
		return err
	}
	return Verify(s.Path, s.SHA256)
}

// AtomicReplace writes data to path using a same-directory temporary file,
// fsync and rename. On failure the original file is left untouched.
func AtomicReplace(path string, data []byte, mode os.FileMode, uid, gid int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := setOwner(tmpName, uid, gid); err != nil {
		return err
	}
	if err := renameWithRetry(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return err
	}
	return Verify(path, Hash(data))
}

// renameWithRetry performs os.Rename with brief exponential backoff on Windows
// to tolerate transient file locks held by antivirus scanners or the client.
func renameWithRetry(src, dst string) error {
	err := os.Rename(src, dst)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	delays := []time.Duration{25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond}
	for _, d := range delays {
		time.Sleep(d)
		if err = os.Rename(src, dst); err == nil {
			return nil
		}
	}
	return err
}

// AppendBlock appends block to path if it is not already present. It writes
// atomically and preserves the file mode and owner. The block must include its
// own surrounding newlines so it can be removed exactly later.
func AppendBlock(path, block string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	if strings.Contains(string(data), block) {
		return false, nil
	}
	uid, gid := fileOwner(info)
	out := make([]byte, 0, len(data)+len(block))
	out = append(out, data...)
	out = append(out, block...)
	if err := AtomicReplace(path, out, info.Mode().Perm(), uid, gid); err != nil {
		return false, err
	}
	return true, nil
}

// RemoveBlock removes the first exact occurrence of block from path. It writes
// atomically and preserves the file mode and owner. Other user changes are kept.
func RemoveBlock(path, block string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	idx := strings.Index(string(data), block)
	if idx < 0 {
		return false, nil
	}
	uid, gid := fileOwner(info)
	out := make([]byte, 0, len(data)-len(block))
	out = append(out, data[:idx]...)
	out = append(out, data[idx+len(block):]...)
	if err := AtomicReplace(path, out, info.Mode().Perm(), uid, gid); err != nil {
		return false, err
	}
	return true, nil
}

// Contains reports whether path contains block.
func Contains(path, block string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return strings.Contains(string(data), block), nil
}

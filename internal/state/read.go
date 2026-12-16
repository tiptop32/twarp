package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

// ReadPrefixes reads the persisted gateway prefixes under a shared lock.
// It never creates the lock or state file, so root callers cannot leave files
// owned by root in the user's configuration directory.
func ReadPrefixes(file, lockFile string) ([]netip.Prefix, error) {
	release, err := LockShared(lockFile)
	if err != nil {
		return nil, err
	}
	defer release()

	state, err := readStateFile(file)
	if err != nil {
		return nil, err
	}
	sortEntries(state.CIDRs)
	return state.prefixes(), nil
}

func readStateFile(file string) (diskState, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return diskState{Version: 1, CIDRs: []Entry{}}, nil
	}
	if err != nil {
		return diskState{}, fmt.Errorf("read state %q: %w", file, err)
	}
	var state diskState
	if err := json.Unmarshal(data, &state); err != nil {
		return diskState{}, fmt.Errorf("decode state %q: %w", file, err)
	}
	if state.Version != 1 {
		return diskState{}, fmt.Errorf("decode state %q: unknown version %d", file, state.Version)
	}
	if state.CIDRs == nil {
		state.CIDRs = []Entry{}
	}
	for i, entry := range state.CIDRs {
		if !entry.CIDR.IsValid() {
			return diskState{}, fmt.Errorf("decode state %q: cidrs[%d] has invalid prefix", file, i)
		}
		if entry.CIDR != entry.CIDR.Masked() {
			return diskState{}, fmt.Errorf("decode state %q: cidrs[%d] is not masked: %s", file, i, entry.CIDR)
		}
		if err := validatePrefixStructure(entry.CIDR); err != nil {
			return diskState{}, fmt.Errorf("decode state %q: cidrs[%d]: %w", file, i, err)
		}
	}
	return state, nil
}

// LockForUpdate serializes install/apply with the first user edit. Publish a
// fully owned inode without ever replacing the lock a concurrent writer chose.
func LockForUpdate(path string, uid, gid int) (func(), error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		tmp, err := os.CreateTemp(filepath.Dir(path), ".gateway-lock-*")
		if err != nil {
			return nil, err
		}
		defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
		if err := tmp.Chown(uid, gid); err != nil {
			return nil, err
		}
		if err := os.Link(tmp.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	return lockShared(path, false)
}

// LockShared takes LOCK_SH on an existing lock file and returns its release
// function. Read-only callers never create a missing lock file.
func LockShared(lockFile string) (func(), error) {
	return lockShared(lockFile, true)
}

func lockShared(lockFile string, optional bool) (func(), error) {
	lock, err := os.OpenFile(lockFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if optional && errors.Is(err, os.ErrNotExist) {
		return func() {}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open lock %q: %w", lockFile, err)
	}
	if info, err := lock.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = lock.Close()
		return nil, fmt.Errorf("not a regular lock file: %s", lockFile)
	}
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_SH)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock %q: %w", lockFile, err)
	}
	return func() {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
		_ = lock.Close()
	}, nil
}

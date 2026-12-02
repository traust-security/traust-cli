package sci

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/zalando/go-keyring"
)

// Store persists the CLI's SCI credential. Implementations must never
// print or log the stored bytes.
type Store interface {
	// Load returns the stored credential, or ErrNotLoggedIn when none
	// exists.
	Load() (*Credentials, error)
	Save(*Credentials) error
	// Delete removes the stored credential. Deleting what does not exist
	// is not an error.
	Delete() error
	// Name names the backend for user-facing messages ("keychain", "file ...").
	Name() string
}

// FileStore keeps the credential in a 0600 file under the CLI workspace.
// It is the fallback for hosts without a usable OS keychain (headless
// Linux, SSH sessions, air-gapped boxes) and the only backend exercised
// in tests.
type FileStore struct {
	Path string
}

// OpenFileStore returns the file store at its conventional location:
// <workspace>/cli/sci-credentials.json.
func OpenFileStore(workspace string) *FileStore {
	return &FileStore{Path: filepath.Join(workspace, "cli", "sci-credentials.json")}
}

func (s *FileStore) Load() (*Credentials, error) {
	info, err := os.Stat(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotLoggedIn
	}
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing to read credential file %s: mode %o is readable by others — chmod 600 it", s.Path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, err
	}
	return decodeCredentials(raw)
}

func (s *FileStore) Save(creds *Credentials) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	// Write to a temp file in the same directory, then rename atomically.
	tmp, err := os.CreateTemp(filepath.Dir(s.Path), ".sci-credentials-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.Path)
}

func (s *FileStore) Delete() error {
	err := os.Remove(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (s *FileStore) Name() string { return "file " + s.Path }

// KeyringStore keeps the credential in the OS keychain (Secret Service on
// Linux, Keychain on macOS, Credential Manager on Windows).
type KeyringStore struct {
	Service string
	Account string
}

const (
	keyringService = "traust-cli"
	keyringAccount = "sci"
)

// OpenKeyringStore returns the keychain store for SCI credentials.
func OpenKeyringStore() *KeyringStore {
	return &KeyringStore{Service: keyringService, Account: keyringAccount}
}

func (s *KeyringStore) Load() (*Credentials, error) {
	raw, err := keyring.Get(s.Service, s.Account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrNotLoggedIn
	}
	if err != nil {
		return nil, fmt.Errorf("keychain read: %w", err)
	}
	return decodeCredentials([]byte(raw))
}

func (s *KeyringStore) Save(creds *Credentials) error {
	raw, err := json.Marshal(creds)
	if err != nil {
		return err
	}
	if err := keyring.Set(s.Service, s.Account, string(raw)); err != nil {
		return fmt.Errorf("keychain write: %w", err)
	}
	return nil
}

func (s *KeyringStore) Delete() error {
	err := keyring.Delete(s.Service, s.Account)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("keychain delete: %w", err)
	}
	return nil
}

func (s *KeyringStore) Name() string { return "OS keychain" }

// AutoStore prefers the OS keychain and falls back to the 0600 file when
// the keychain is unavailable (or has no entry) — the headless default.
type AutoStore struct {
	Keyring *KeyringStore
	File    *FileStore
}

func (s *AutoStore) Load() (*Credentials, error) {
	if creds, err := s.Keyring.Load(); err == nil {
		return creds, nil
	}
	return s.File.Load()
}

func (s *AutoStore) Save(creds *Credentials) error {
	if err := s.Keyring.Save(creds); err == nil {
		// Keep the file fallback clean of stale credentials.
		_ = s.File.Delete()
		return nil
	}
	return s.File.Save(creds)
}

func (s *AutoStore) Delete() error {
	// Delete everywhere; report the first error, best effort for the rest.
	keyringErr := s.Keyring.Delete()
	fileErr := s.File.Delete()
	if keyringErr != nil {
		return keyringErr
	}
	return fileErr
}

func (s *AutoStore) Name() string {
	if _, err := s.Keyring.Load(); err == nil {
		return s.Keyring.Name()
	}
	return s.File.Name()
}

// OpenStore returns the production store for a workspace: keychain first,
// 0600 file fallback.
func OpenStore(workspace string) *AutoStore {
	return &AutoStore{Keyring: OpenKeyringStore(), File: OpenFileStore(workspace)}
}

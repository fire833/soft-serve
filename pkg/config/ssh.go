package config

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/fire833/soft-serve/pkg/keygen"
	"golang.org/x/crypto/ssh"
)

var (
	// ErrNilConfig is returned when a nil config is passed to a function.
	ErrNilConfig = errors.New("nil config")

	// ErrEmptySSHKeyPath is returned when the SSH key path is empty.
	ErrEmptySSHKeyPath = errors.New("empty SSH key path")

	// ErrNoEd25519HostKey is returned by KeyPair when none of the SSH host
	// keys is an Ed25519 key.
	ErrNoEd25519HostKey = errors.New("no ed25519 SSH host key configured")
)

// Default host keys, relative to the data path.
var (
	defaultEd25519HostKeyPath = filepath.Join("ssh", "soft_serve_host_ed25519")
	defaultMLDSAHostKeyPath   = filepath.Join("ssh", "soft_serve_host_mldsa44-ed25519")
)

// SSHHostKeyPaths returns the absolute paths of the SSH server's host keys,
// in the order they are loaded.
//
// The deprecated key_path comes first, so a server upgraded from a single
// host key keeps serving it, and keeps signing tokens with it (see KeyPair).
// When host_key_paths is empty the default keys follow; key_path, if set,
// takes the place of the default ed25519 key.
func (c *Config) SSHHostKeyPaths() []string {
	explicit := slices.DeleteFunc(slices.Clone(c.SSH.HostKeyPaths), func(s string) bool {
		return strings.TrimSpace(s) == ""
	})

	var paths []string
	if c.SSH.KeyPath != "" {
		paths = append(paths, c.SSH.KeyPath)
	}
	switch {
	case len(explicit) > 0:
		paths = append(paths, explicit...)
	case c.SSH.KeyPath != "":
		paths = append(paths, defaultMLDSAHostKeyPath)
	default:
		paths = append(paths, defaultEd25519HostKeyPath, defaultMLDSAHostKeyPath)
	}

	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			p = filepath.Join(c.DataPath, p)
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// hostKeyType returns the type of key to generate at path, read from the end
// of the file name: "mldsa44-ed25519", "ed25519", "ecdsa" or "rsa". A trailing
// "_key", as in OpenSSH's ssh_host_ed25519_key, is ignored. Names that match
// no type get an ed25519 key, which is what key_path always generated.
func hostKeyType(path string) keygen.KeyType {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(path)), "_key")
	// MLDSA44Ed25519 goes first: its name also ends in "ed25519".
	for _, t := range []keygen.KeyType{keygen.MLDSA44Ed25519, keygen.Ed25519, keygen.ECDSA, keygen.RSA} {
		if strings.HasSuffix(name, string(t)) {
			return t
		}
	}
	return keygen.MLDSA44Ed25519
}

// HostKeySigners loads the SSH server's host keys from SSHHostKeyPaths,
// generating and writing any that do not exist yet (see hostKeyType for the
// type generated).
//
// An SSH server offers at most one key per key type, so two keys of the same
// type are an error rather than one silently replacing the other.
func HostKeySigners(cfg *Config) ([]ssh.Signer, error) {
	if cfg == nil {
		return nil, ErrNilConfig
	}

	paths := cfg.SSHHostKeyPaths()
	if len(paths) == 0 {
		return nil, ErrEmptySSHKeyPath
	}

	signers := make([]ssh.Signer, 0, len(paths))
	seen := make(map[string]string, len(paths))
	for _, path := range paths {
		kp, err := keygen.New(path, keygen.WithKeyType(hostKeyType(path)), keygen.WithWrite())
		if err != nil {
			return nil, fmt.Errorf("ssh host key %s: %w", path, err)
		}

		signer, err := ssh.NewSignerFromKey(kp.PrivateKey())
		if err != nil {
			return nil, fmt.Errorf("ssh host key %s: %w", path, err)
		}

		typ := signer.PublicKey().Type()
		if other, ok := seen[typ]; ok {
			return nil, fmt.Errorf("ssh host keys %s and %s are both %s: configure one key per type", other, path, typ)
		}
		seen[typ] = path
		signers = append(signers, signer)
	}

	return signers, nil
}

// KeyPair returns the first Ed25519 key among the server's SSH host keys. It
// signs and verifies the server's JSON web tokens, which use EdDSA.
//
// As before host keys could be listed, a key that does not exist yet is
// generated in memory but not written; HostKeySigners writes it when the SSH
// server starts.
func KeyPair(cfg *Config) (*keygen.SSHKeyPair, error) {
	if cfg == nil {
		return nil, ErrNilConfig
	}

	paths := cfg.SSHHostKeyPaths()
	if len(paths) == 0 {
		return nil, ErrEmptySSHKeyPath
	}

	for _, path := range paths {
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			if hostKeyType(path) != keygen.Ed25519 {
				continue
			}
			return keygen.New(path, keygen.WithKeyType(keygen.Ed25519))
		}

		kp, err := keygen.New(path)
		if err != nil {
			return nil, fmt.Errorf("ssh host key %s: %w", path, err)
		}
		if _, ok := kp.PrivateKey().(*ed25519.PrivateKey); ok {
			return kp, nil
		}
	}

	return nil, ErrNoEd25519HostKey
}

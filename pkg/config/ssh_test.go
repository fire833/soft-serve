package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fire833/soft-serve/pkg/keygen"
	"github.com/matryer/is"
	"golang.org/x/crypto/ssh"
)

func TestBadSSHKeyPair(t *testing.T) {
	if _, err := KeyPair(nil); err == nil {
		t.Errorf("KeyPair(nil) => _, nil, want non-nil error")
	}
}

func TestGoodSSHKeyPair(t *testing.T) {
	cfg := &Config{
		SSH: SSHConfig{
			KeyPath: "testdata/ssh_host_ed25519_key",
		},
	}

	if _, err := KeyPair(cfg); err != nil {
		t.Errorf("cfg.SSH.KeyPair() => _, %v, want nil error", err)
	}
}

func TestSSHHostKeyPaths(t *testing.T) {
	td := t.TempDir()
	ed := filepath.Join(td, "ssh", "soft_serve_host_ed25519")
	mldsa := filepath.Join(td, "ssh", "soft_serve_host_mldsa44-ed25519")
	legacy := filepath.Join(td, "legacy")

	for name, tc := range map[string]struct {
		ssh  SSHConfig
		want []string
	}{
		"defaults": {
			want: []string{ed, mldsa},
		},
		"legacy key path replaces default ed25519": {
			ssh:  SSHConfig{KeyPath: legacy},
			want: []string{legacy, mldsa},
		},
		"host key paths replace defaults": {
			ssh:  SSHConfig{HostKeyPaths: []string{"a_ed25519", ""}},
			want: []string{filepath.Join(td, "a_ed25519")},
		},
		"legacy key path goes first, once": {
			ssh:  SSHConfig{KeyPath: legacy, HostKeyPaths: []string{"a_ed25519", legacy}},
			want: []string{legacy, filepath.Join(td, "a_ed25519")},
		},
		"blank host key paths fall back to defaults": {
			ssh:  SSHConfig{HostKeyPaths: []string{" "}},
			want: []string{ed, mldsa},
		},
	} {
		t.Run(name, func(t *testing.T) {
			is := is.New(t)
			cfg := &Config{DataPath: td, SSH: tc.ssh}
			is.Equal(cfg.SSHHostKeyPaths(), tc.want)
		})
	}
}

func TestHostKeyType(t *testing.T) {
	for path, want := range map[string]keygen.KeyType{
		"ssh/soft_serve_host_ed25519":         keygen.Ed25519,
		"ssh/soft_serve_host_mldsa44-ed25519": keygen.MLDSA44Ed25519,
		"/etc/ssh/ssh_host_ecdsa_key":         keygen.ECDSA,
		"/etc/ssh/ssh_host_RSA_key":           keygen.RSA,
		"/etc/ssh/ssh_host_ed25519_key":       keygen.Ed25519,
		"ssh/soft_serve_host":                 keygen.Ed25519,
	} {
		if got := hostKeyType(path); got != want {
			t.Errorf("hostKeyType(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestHostKeySignersGeneratesDefaults(t *testing.T) {
	is := is.New(t)
	cfg := &Config{DataPath: t.TempDir()}

	signers, err := HostKeySigners(cfg)
	is.NoErr(err)
	is.Equal(len(signers), 2)
	is.Equal(signers[0].PublicKey().Type(), ssh.KeyAlgoED25519)
	is.Equal(signers[1].PublicKey().Type(), ssh.KeyAlgoMLDSA44Ed25519)

	for _, p := range cfg.SSHHostKeyPaths() {
		_, err := os.Stat(p)
		is.NoErr(err) // private key written
		_, err = os.Stat(p + ".pub")
		is.NoErr(err) // public key written
	}

	// A second load reads the same keys back.
	again, err := HostKeySigners(cfg)
	is.NoErr(err)
	for i := range signers {
		is.Equal(again[i].PublicKey().Marshal(), signers[i].PublicKey().Marshal())
	}
}

func TestHostKeySignersRejectsDuplicateType(t *testing.T) {
	is := is.New(t)
	cfg := &Config{
		DataPath: t.TempDir(),
		SSH:      SSHConfig{HostKeyPaths: []string{"one_ed25519", "two_ed25519"}},
	}

	_, err := HostKeySigners(cfg)
	is.True(err != nil)
	is.True(strings.Contains(err.Error(), "one key per type"))
}

func TestKeyPairPicksEd25519HostKey(t *testing.T) {
	is := is.New(t)
	cfg := &Config{
		DataPath: t.TempDir(),
		SSH:      SSHConfig{HostKeyPaths: []string{"host_mldsa44-ed25519", "host_ed25519"}},
	}

	signers, err := HostKeySigners(cfg)
	is.NoErr(err)

	kp, err := KeyPair(cfg)
	is.NoErr(err)
	is.Equal(kp.PublicKey().Marshal(), signers[1].PublicKey().Marshal())
}

func TestKeyPairWithoutEd25519HostKey(t *testing.T) {
	is := is.New(t)
	cfg := &Config{
		DataPath: t.TempDir(),
		SSH:      SSHConfig{HostKeyPaths: []string{"host_mldsa44-ed25519"}},
	}

	// Missing, and not to be generated as ed25519.
	_, err := KeyPair(cfg)
	is.True(errors.Is(err, ErrNoEd25519HostKey))

	// Present, but not ed25519.
	_, err = HostKeySigners(cfg)
	is.NoErr(err)
	_, err = KeyPair(cfg)
	is.True(errors.Is(err, ErrNoEd25519HostKey))
}

func TestParseHostKeyPathsEnv(t *testing.T) {
	is := is.New(t)
	td := t.TempDir()
	t.Setenv("SOFT_SERVE_DATA_PATH", td)
	t.Setenv("SOFT_SERVE_SSH_HOST_KEY_PATHS", "ssh/a_ed25519,/abs/b_mldsa44-ed25519")

	cfg := DefaultConfig()
	is.NoErr(cfg.ParseEnv())
	is.Equal(cfg.SSH.HostKeyPaths, []string{filepath.Join(td, "ssh", "a_ed25519"), "/abs/b_mldsa44-ed25519"})
}

func TestHostKeyPathsSurviveEnviron(t *testing.T) {
	is := is.New(t)
	td := t.TempDir()
	cfg := &Config{DataPath: td, SSH: SSHConfig{KeyPath: "legacy"}}
	is.NoErr(cfg.Validate())
	want := cfg.SSHHostKeyPaths()

	// Hooks get the config through Environ; the host keys must come out the
	// same on the other side.
	t.Setenv("SOFT_SERVE_DATA_PATH", td)
	for _, e := range cfg.Environ() {
		k, v, _ := strings.Cut(e, "=")
		if strings.HasPrefix(k, "SOFT_SERVE_SSH_") && strings.Contains(k, "KEY_PATH") {
			t.Setenv(k, v)
		}
	}

	sub := DefaultConfig()
	is.NoErr(sub.ParseEnv())
	is.Equal(sub.SSHHostKeyPaths(), want)
}

func TestConfigFileRoundTripsHostKeyPaths(t *testing.T) {
	is := is.New(t)
	td := t.TempDir()
	cfg := &Config{
		DataPath: td,
		SSH: SSHConfig{
			HostKeyPaths: []string{"ssh/one_ed25519", "ssh/two_mldsa44-ed25519"},
			KeyPath:      "ssh/legacy",
		},
	}
	is.NoErr(cfg.WriteConfig())

	got := &Config{DataPath: td}
	is.NoErr(got.ParseFile())
	is.Equal(got.SSH.HostKeyPaths, []string{
		filepath.Join(td, "ssh", "one_ed25519"),
		filepath.Join(td, "ssh", "two_mldsa44-ed25519"),
	})
	is.Equal(got.SSH.KeyPath, filepath.Join(td, "ssh", "legacy"))

	// An empty list writes an empty list, not a null that drops the defaults
	// on the floor (it would not, but keep the file honest).
	empty := &Config{DataPath: t.TempDir()}
	is.NoErr(empty.WriteConfig())
	bts, err := os.ReadFile(empty.ConfigPath())
	is.NoErr(err)
	is.True(strings.Contains(string(bts), "host_key_paths: []"))
	is.True(!strings.Contains(string(bts), "key_path:"))
}

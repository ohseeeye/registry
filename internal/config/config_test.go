package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/pkg/ociauth"
)

func writeFile(t *testing.T, filename, contents string) {
	t.Helper()
	if err := os.WriteFile(filename, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCredentialsStayScopedToUpstream(t *testing.T) {
	credentials := hostCredentials{host: "registry.example", entry: ociauth.ConfigEntry{Username: "reader", Password: "secret"}}
	entry, err := credentials.EntryForRegistry("registry.example")
	if err != nil || entry.Username != "reader" || entry.Password != "secret" {
		t.Fatal("upstream credentials missing")
	}
	entry, err = credentials.EntryForRegistry("other.example")
	if err != nil || entry != (ociauth.ConfigEntry{}) {
		t.Fatal("credentials leaked to another registry host")
	}
}

func TestLoadDefaults(t *testing.T) {
	for _, input := range []string{"", "# empty\n", "{}", "version: 1\nupstreams: []"} {
		filename := filepath.Join(t.TempDir(), "registry.yaml")
		writeFile(t, filename, input)
		cfg, err := Load(filename)
		if err != nil {
			t.Fatal(err)
		}
		local := ocimem.New()
		registry, err := cfg.Wrap(local, nil)
		if err != nil || registry != local {
			t.Fatalf("empty config changed the local registry: %v", err)
		}
	}
	cfg, err := Load("")
	if err != nil || cfg.Version != 1 || len(cfg.Upstreams) != 0 {
		t.Fatalf("no-config defaults: %+v, %v", cfg, err)
	}
}

func TestLoadValidation(t *testing.T) {
	tests := []struct{ name, yaml string }{
		{"version", "version: 2"},
		{"unknown field", "upstreems: []"},
		{"multiple documents", "version: 1\n---\nversion: 1"},
		{"duplicate key", "version: 1\nversion: 1"},
		{"missing name", "upstreams: [{host: example.com, match: ['**']}]"},
		{"bad name", "upstreams: [{name: ../escape, host: example.com, match: ['**']}]"},
		{"duplicate names", "upstreams: [{name: same, host: a.example, match: ['a/**']}, {name: same, host: b.example, match: ['b/**']}]"},
		{"missing host", "upstreams: [{name: test, match: ['**']}]"},
		{"URL host", "upstreams: [{name: test, host: 'https://example.com', match: ['**']}]"},
		{"host path", "upstreams: [{name: test, host: example.com/team, match: ['**']}]"},
		{"host credentials", "upstreams: [{name: test, host: 'user:pass@example.com', match: ['**']}]"},
		{"host query", "upstreams: [{name: test, host: 'example.com?x=y', match: ['**']}]"},
		{"missing matches", "upstreams: [{name: test, host: example.com}]"},
		{"bad glob", "upstreams: [{name: test, host: example.com, match: ['[']}]"},
		{"embedded globstar", "upstreams: [{name: test, host: example.com, match: ['team/**/image']}]"},
		{"brace alternatives", "upstreams: [{name: test, host: example.com, match: ['{team,library}/**']}]"},
		{"username only", "upstreams: [{name: test, host: example.com, match: ['**'], username: reader}]"},
		{"password file only", "upstreams: [{name: test, host: example.com, match: ['**'], password_file: secret}]"},
		{"inline password", "upstreams: [{name: test, host: example.com, match: ['**'], password: secret}]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "registry.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}

func TestRelativePasswordFileAndFailures(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "registry.yaml")
	writeFile(t, filename, "upstreams: [{name: test, host: example.com, match: ['**'], username: reader, password_file: secret}]")
	cfg, err := Load(filename)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstreams[0].PasswordFile != filepath.Join(dir, "secret") {
		t.Fatal("password path was not resolved relative to config")
	}
	for _, contents := range []string{"", "\n"} {
		writeFile(t, filepath.Join(dir, "secret"), contents)
		_, err := cfg.Wrap(ocimem.New(), nil)
		if err == nil || !strings.Contains(err.Error(), "password file is empty") {
			t.Fatalf("empty secret: %v", err)
		}
	}
	cfg.Upstreams[0].PasswordFile = filepath.Join(dir, "missing")
	if _, err := cfg.Wrap(ocimem.New(), nil); err == nil {
		t.Fatal("accepted missing secret file")
	}
}

func TestLoadTailscaleConfig(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "tailscale.yaml")
	writeFile(t, filename, `
version: 1
tailscale:
  hostname: oci-reg
  state_dir: /data/tsnet
  auth_key_file: secrets/ts-authkey
  control_url: https://headscale.example.com
  ephemeral: true
  tls: false
  listen: ":8080"
  capability: example.com/cap/registry
  enforce_capabilities: true
`)
	cfg, err := Load(filename)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tailscale == nil {
		t.Fatal("expected tailscale config")
	}
	ts := cfg.Tailscale
	if ts.Hostname != "oci-reg" || ts.StateDir != "/data/tsnet" || ts.ControlURL != "https://headscale.example.com" || !ts.Ephemeral || ts.TLS == nil || *ts.TLS || ts.Listen != ":8080" || ts.Capability != "example.com/cap/registry" || !ts.EnforceCapabilities {
		t.Fatalf("unexpected tailscale config: %+v", ts)
	}
	wantKeyFile := filepath.Join(dir, "secrets", "ts-authkey")
	if ts.AuthKeyFile != wantKeyFile {
		t.Fatalf("auth_key_file = %q; want %q", ts.AuthKeyFile, wantKeyFile)
	}
}

func TestTailscaleConfigValidation(t *testing.T) {
	tests := []struct{ name, yaml string }{
		{"unknown tailscale field", "tailscale:\n  bogus: true"},
		{"invalid capability no cap", "tailscale:\n  capability: ohseeeye.dev/registry"},
		{"invalid capability no dot", "tailscale:\n  capability: localhost/cap/registry"},
		{"invalid capability scheme", "tailscale:\n  capability: https://ohseeeye.dev/cap/registry"},
		{"invalid capability empty name", "tailscale:\n  capability: ohseeeye.dev/cap/"},
		{"invalid capability trailing slash", "tailscale:\n  capability: ohseeeye.dev/cap/registry/"},
		{"invalid control url scheme", "tailscale:\n  control_url: ftp://headscale.example.com"},
		{"invalid control url no host", "tailscale:\n  control_url: https://"},
		{"invalid control url bare host", "tailscale:\n  control_url: headscale.example.com"},
		{"invalid listen no port", "tailscale:\n  listen: '443'"},
		{"invalid listen empty port", "tailscale:\n  listen: '127.0.0.1:'"},
		{"invalid hostname slash", "tailscale:\n  hostname: bad/name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "tailscale.yaml")
			writeFile(t, filename, tt.yaml)
			if _, err := Load(filename); err == nil {
				t.Fatal("accepted invalid tailscale configuration")
			}
		})
	}
}

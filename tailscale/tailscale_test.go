package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ohseeeye/registry/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func parseTestFlags(t *testing.T, args ...string) (cliFlags, map[string]bool) {
	t.Helper()
	fs := flag.NewFlagSet("registry-tailscale", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	flags, visited, err := parseFlags(fs, args)
	if err != nil {
		t.Fatalf("parseFlags(%v): %v", args, err)
	}
	return flags, visited
}

func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveSettingsDefaults(t *testing.T) {
	flags, visited := parseTestFlags(t, "-data", "/var/lib/registry")
	got, err := resolveSettings(flags, visited, nil, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "registry" ||
		got.StateDir != filepath.Join("/var/lib/registry", "tsnet") ||
		got.AuthKey != "" ||
		got.ControlURL != "" ||
		got.Ephemeral ||
		!got.TLS ||
		got.Listen != ":443" ||
		got.Capability != config.DefaultTailscaleCapability ||
		got.EnforceCapabilities {
		t.Fatalf("unexpected defaults: %+v", got)
	}
}

func TestResolveSettingsYAMLOverridesDefaults(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "authkey")
	if err := os.WriteFile(keyPath, []byte("tskey-auth-from-yaml\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	flags, visited := parseTestFlags(t)
	tsCfg := &config.TailscaleConfig{
		Hostname:            "corp-reg",
		StateDir:            "/data/custom-tsnet",
		AuthKeyFile:         keyPath,
		ControlURL:          "https://headscale.example.com",
		Ephemeral:           true,
		TLS:                 boolPtr(false),
		Capability:          "corp.example/cap/oci",
		EnforceCapabilities: true,
	}

	got, err := resolveSettings(flags, visited, tsCfg, envMap(map[string]string{
		"TS_AUTHKEY": "tskey-auth-from-env",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "corp-reg" ||
		got.StateDir != "/data/custom-tsnet" ||
		got.AuthKey != "tskey-auth-from-yaml" ||
		got.ControlURL != "https://headscale.example.com" ||
		!got.Ephemeral ||
		got.TLS ||
		got.Listen != ":80" ||
		got.Capability != "corp.example/cap/oci" ||
		!got.EnforceCapabilities {
		t.Fatalf("unexpected YAML-resolved settings: %+v", got)
	}
}

func TestResolveSettingsCLIOverridesYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	yamlKeyPath := filepath.Join(dir, "yaml-key")
	cliKeyPath := filepath.Join(dir, "cli-key")
	if err := os.WriteFile(yamlKeyPath, []byte("tskey-from-yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliKeyPath, []byte("tskey-from-cli\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tsCfg := &config.TailscaleConfig{
		Hostname:            "yaml-host",
		StateDir:            "/yaml/state",
		AuthKeyFile:         yamlKeyPath,
		ControlURL:          "https://yaml.example.com",
		Ephemeral:           true,
		TLS:                 boolPtr(false),
		Listen:              ":5000",
		Capability:          "yaml.example/cap/reg",
		EnforceCapabilities: true,
	}

	flags, visited := parseTestFlags(t,
		"-hostname", "cli-host",
		"-ts-state-dir", "/cli/state",
		"-ts-authkey-file", cliKeyPath,
		"-ts-control-url", "https://cli.example.com",
		"-ts-ephemeral=false",
		"-tls=true",
		"-listen", ":8443",
		"-ts-capability", "cli.example/cap/reg",
		"-ts-enforce-capabilities=false",
	)

	got, err := resolveSettings(flags, visited, tsCfg, envMap(map[string]string{
		"TS_AUTHKEY": "tskey-from-env",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != "cli-host" ||
		got.StateDir != "/cli/state" ||
		got.AuthKey != "tskey-from-cli" ||
		got.ControlURL != "https://cli.example.com" ||
		got.Ephemeral ||
		!got.TLS ||
		got.Listen != ":8443" ||
		got.Capability != "cli.example/cap/reg" ||
		got.EnforceCapabilities {
		t.Fatalf("unexpected CLI-overridden settings: %+v", got)
	}
}

func TestResolveSettingsAuthKeyPrecedenceAndErrors(t *testing.T) {
	t.Run("env fallback when no file configured", func(t *testing.T) {
		flags, visited := parseTestFlags(t)
		got, err := resolveSettings(flags, visited, nil, envMap(map[string]string{
			"TS_AUTHKEY": "tskey-auth-env-123",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got.AuthKey != "tskey-auth-env-123" {
			t.Fatalf("AuthKey = %q; want tskey-auth-env-123", got.AuthKey)
		}
	})

	t.Run("explicit empty CLI authkey-file overrides YAML and falls back to env", func(t *testing.T) {
		flags, visited := parseTestFlags(t, "-ts-authkey-file", "")
		tsCfg := &config.TailscaleConfig{AuthKeyFile: "/nonexistent/yaml-key"}
		got, err := resolveSettings(flags, visited, tsCfg, envMap(map[string]string{
			"TS_AUTHKEY": "tskey-auth-env-override",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got.AuthKey != "tskey-auth-env-override" {
			t.Fatalf("AuthKey = %q; want tskey-auth-env-override", got.AuthKey)
		}
	})

	t.Run("missing auth key file fails", func(t *testing.T) {
		flags, visited := parseTestFlags(t, "-ts-authkey-file", filepath.Join(t.TempDir(), "missing"))
		if _, err := resolveSettings(flags, visited, nil, envMap(nil)); err == nil {
			t.Fatal("expected error for missing auth key file")
		}
	})

	t.Run("empty auth key file fails", func(t *testing.T) {
		for _, contents := range []string{"", "\n", "\r\n", "   \n"} {
			path := filepath.Join(t.TempDir(), "authkey")
			if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			flags, visited := parseTestFlags(t, "-ts-authkey-file", path)
			_, err := resolveSettings(flags, visited, nil, envMap(nil))
			if err == nil || !strings.Contains(err.Error(), "auth key file is empty") {
				t.Fatalf("contents %q: got err=%v; want empty auth key file error", contents, err)
			}
		}
	})
}

func TestResolveSettingsListenDefaultFollowsTLSFlag(t *testing.T) {
	flags, visited := parseTestFlags(t, "-tls=false")
	got, err := resolveSettings(flags, visited, nil, envMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.TLS || got.Listen != ":80" {
		t.Fatalf("got tls=%t listen=%q; want false and :80", got.TLS, got.Listen)
	}
}

func TestResolveSettingsRejectsInvalidFlags(t *testing.T) {
	cases := [][]string{
		{"-hostname", ""},
		{"-hostname", "bad/name"},
		{"-ts-state-dir", ""},
		{"-ts-capability", "not-a-capability"},
		{"-ts-control-url", "not-a-url"},
		{"-listen", "443"},
	}
	for _, args := range cases {
		flags, visited := parseTestFlags(t, args...)
		if _, err := resolveSettings(flags, visited, nil, envMap(nil)); err == nil {
			t.Errorf("accepted invalid flags %v", args)
		}
	}
}

// Package config loads the optional registry routing configuration.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const DefaultTailscaleCapability = "ohseeeye.dev/cap/registry"

type Config struct {
	Version   int              `yaml:"version"`
	UI        *UIConfig        `yaml:"ui"`
	Upstreams []Upstream       `yaml:"upstreams"`
	Tailscale *TailscaleConfig `yaml:"tailscale"`
}

type TailscaleConfig struct {
	Hostname            string `yaml:"hostname"`
	StateDir            string `yaml:"state_dir"`
	AuthKeyFile         string `yaml:"auth_key_file"`
	ControlURL          string `yaml:"control_url"`
	Ephemeral           bool   `yaml:"ephemeral"`
	TLS                 *bool  `yaml:"tls"`
	Listen              string `yaml:"listen"`
	Capability          string `yaml:"capability"`
	EnforceCapabilities bool   `yaml:"enforce_capabilities"`
}

type Upstream struct {
	Name                string   `yaml:"name"`
	Match               []string `yaml:"match"`
	Host                string   `yaml:"host"`
	Username            string   `yaml:"username"`
	PasswordFile        string   `yaml:"password_file"`
	Insecure            bool     `yaml:"insecure"`
	CacheTags           bool     `yaml:"cache_tags"`
	FallbackTagsOnError bool     `yaml:"fallback_tags_on_error"`
}

var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// Load returns a local-only configuration when filename is empty. Relative
// password paths are resolved against the YAML file, not the working directory.
func Load(filename string) (Config, error) {
	cfg := Config{Version: 1}
	if filename == "" {
		return cfg, nil
	}
	f, err := os.Open(filename)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	decoder := yaml.NewDecoder(f)
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("config must contain exactly one YAML document")
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	for i := range cfg.Upstreams {
		u := &cfg.Upstreams[i]
		if u.PasswordFile != "" && !filepath.IsAbs(u.PasswordFile) {
			u.PasswordFile = filepath.Join(filepath.Dir(filename), u.PasswordFile)
		}
	}
	if cfg.Tailscale != nil && cfg.Tailscale.AuthKeyFile != "" && !filepath.IsAbs(cfg.Tailscale.AuthKeyFile) {
		cfg.Tailscale.AuthKeyFile = filepath.Join(filepath.Dir(filename), cfg.Tailscale.AuthKeyFile)
	}
	return cfg, nil
}

func (cfg Config) Validate() error {
	if cfg.Version != 1 {
		return fmt.Errorf("unsupported config version %d (want 1)", cfg.Version)
	}
	names := make(map[string]bool)
	for i, u := range cfg.Upstreams {
		label := fmt.Sprintf("upstreams[%d]", i)
		if !validName.MatchString(u.Name) || names[u.Name] {
			return fmt.Errorf("%s: name must be unique and match %s", label, validName)
		}
		names[u.Name] = true
		parsed, err := url.Parse("https://" + u.Host)
		if err != nil || u.Host == "" || strings.TrimSpace(u.Host) != u.Host || parsed.Host != u.Host || parsed.Hostname() == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("%s: host must be a hostname or host:port, without a scheme or path", label)
		}
		if (u.Username == "") != (u.PasswordFile == "") {
			return fmt.Errorf("%s: username and password_file must be provided together", label)
		}
		if len(u.Match) == 0 {
			return fmt.Errorf("%s: match must contain at least one repository glob", label)
		}
		for _, pattern := range u.Match {
			if err := ValidateRepositoryPattern(pattern); err != nil {
				return fmt.Errorf("%s: invalid repository glob %q: %w", label, pattern, err)
			}
		}
	}
	if cfg.UI != nil {
		if err := cfg.UI.Validate(); err != nil {
			return fmt.Errorf("ui: %w", err)
		}
	}
	if cfg.Tailscale != nil {
		if err := cfg.Tailscale.Validate(); err != nil {
			return fmt.Errorf("tailscale: %w", err)
		}
	}
	return nil
}

// Validate checks optional Tailscale configuration fields when present.
func (ts TailscaleConfig) Validate() error {
	if ts.Hostname != "" {
		if strings.TrimSpace(ts.Hostname) != ts.Hostname || strings.ContainsAny(ts.Hostname, " \t\r\n/") {
			return fmt.Errorf("invalid hostname %q", ts.Hostname)
		}
	}
	if ts.ControlURL != "" {
		if err := ValidateTailscaleControlURL(ts.ControlURL); err != nil {
			return err
		}
	}
	if ts.Listen != "" {
		if err := ValidateTailscaleListen(ts.Listen); err != nil {
			return err
		}
	}
	if ts.Capability != "" {
		if err := ValidateTailscaleCapability(ts.Capability); err != nil {
			return err
		}
	}
	return nil
}

// ValidateTailscaleControlURL validates an optional Tailscale coordination server URL.
func ValidateTailscaleControlURL(raw string) error {
	if strings.TrimSpace(raw) != raw {
		return fmt.Errorf("invalid control_url %q: leading or trailing whitespace", raw)
	}
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" || parsed.User != nil {
		return fmt.Errorf("invalid control_url %q: must be an http or https URL with a host", raw)
	}
	return nil
}

// ValidateTailscaleListen validates a host:port listen address for tsnet.
func ValidateTailscaleListen(listen string) error {
	if strings.TrimSpace(listen) != listen {
		return fmt.Errorf("invalid listen address %q", listen)
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return fmt.Errorf("invalid listen address %q: must be host:port (for example :443)", listen)
	}
	return nil
}

// ValidateTailscaleCapability validates a Tailscale peer capability name of the
// form <domain>/cap/<name> (for example ohseeeye.dev/cap/registry).
func ValidateTailscaleCapability(capKey string) error {
	if capKey == "" || strings.TrimSpace(capKey) != capKey || strings.ContainsAny(capKey, " \t\r\n") || strings.Contains(capKey, "://") {
		return fmt.Errorf("invalid capability %q: must have format <domain>/cap/<name>", capKey)
	}
	domain, name, ok := strings.Cut(capKey, "/cap/")
	if !ok || domain == "" || name == "" {
		return fmt.Errorf("invalid capability %q: must have format <domain>/cap/<name>", capKey)
	}
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") || strings.Contains(domain, "/") {
		return fmt.Errorf("invalid capability %q: domain must contain a dot", capKey)
	}
	parsed, err := url.Parse("https://" + domain)
	if err != nil || parsed.Host != domain || parsed.Hostname() != domain || parsed.Port() != "" {
		return fmt.Errorf("invalid capability %q: invalid domain %q", capKey, domain)
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.Contains(name, "//") {
		return fmt.Errorf("invalid capability %q: invalid capability path %q", capKey, name)
	}
	return nil
}

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ohseeeye/registry/internal/config"
)

const (
	defaultHostname    = "registry"
	defaultDataDir     = "./data"
	defaultListenTLS   = ":443"
	defaultListenPlain = ":80"
)

type cliFlags struct {
	dataDir             string
	configFile          string
	shutdownTimeout     time.Duration
	hostname            string
	stateDir            string
	authKeyFile         string
	controlURL          string
	ephemeral           bool
	tls                 bool
	listen              string
	capability          string
	enforceCapabilities bool
	uiEnabled           bool
	uiAllowManage       bool
}

type tailscaleSettings struct {
	Hostname            string
	StateDir            string
	AuthKey             string
	ControlURL          string
	Ephemeral           bool
	TLS                 bool
	Listen              string
	Capability          string
	EnforceCapabilities bool
}

func parseFlags(fs *flag.FlagSet, args []string) (cliFlags, map[string]bool, error) {
	var f cliFlags
	fs.StringVar(&f.dataDir, "data", defaultDataDir, "SQLite metadata and blob storage directory")
	fs.StringVar(&f.configFile, "config", "", "optional YAML configuration file")
	fs.DurationVar(&f.shutdownTimeout, "shutdown-timeout", 30*time.Second, "time to let active requests finish")
	fs.StringVar(&f.hostname, "hostname", defaultHostname, "Tailscale node hostname")
	fs.StringVar(&f.stateDir, "ts-state-dir", "", "Tailscale state directory (default <data>/tsnet)")
	fs.StringVar(&f.authKeyFile, "ts-authkey-file", "", "path to file containing a Tailscale auth key")
	fs.StringVar(&f.controlURL, "ts-control-url", "", "optional Tailscale coordination server URL")
	fs.BoolVar(&f.ephemeral, "ts-ephemeral", false, "register as an ephemeral Tailscale node")
	fs.BoolVar(&f.tls, "tls", true, "serve HTTPS using Tailscale automatic certificates")
	fs.StringVar(&f.listen, "listen", "", "tailnet listen address (default :443 with -tls, :80 without)")
	fs.StringVar(&f.capability, "ts-capability", config.DefaultTailscaleCapability, "Tailscale peer capability name for ACL grants")
	fs.BoolVar(&f.enforceCapabilities, "ts-enforce-capabilities", false, "require matching Tailscale ACL capability grants for all requests")
	fs.BoolVar(&f.uiEnabled, "ui", true, "serve the embedded ociui web interface alongside /v2")
	fs.BoolVar(&f.uiAllowManage, "ui-allow-manage", false, "enable opt-in tag/manifest management actions in the web UI")

	if err := fs.Parse(args); err != nil {
		return cliFlags{}, nil, err
	}
	visited := make(map[string]bool)
	fs.Visit(func(fl *flag.Flag) {
		visited[fl.Name] = true
	})
	return f, visited, nil
}

func resolveSettings(flags cliFlags, visited map[string]bool, tsCfg *config.TailscaleConfig, getenv func(string) string) (tailscaleSettings, error) {
	settings := tailscaleSettings{
		Hostname:   defaultHostname,
		StateDir:   filepath.Join(flags.dataDir, "tsnet"),
		TLS:        true,
		Capability: config.DefaultTailscaleCapability,
	}

	var authKeyFile string
	if tsCfg != nil {
		if tsCfg.Hostname != "" {
			settings.Hostname = tsCfg.Hostname
		}
		if tsCfg.StateDir != "" {
			settings.StateDir = tsCfg.StateDir
		}
		authKeyFile = tsCfg.AuthKeyFile
		if tsCfg.ControlURL != "" {
			settings.ControlURL = tsCfg.ControlURL
		}
		settings.Ephemeral = tsCfg.Ephemeral
		if tsCfg.TLS != nil {
			settings.TLS = *tsCfg.TLS
		}
		if tsCfg.Listen != "" {
			settings.Listen = tsCfg.Listen
		}
		if tsCfg.Capability != "" {
			settings.Capability = tsCfg.Capability
		}
		settings.EnforceCapabilities = tsCfg.EnforceCapabilities
	}

	if visited["hostname"] {
		settings.Hostname = flags.hostname
	}
	if visited["ts-state-dir"] {
		settings.StateDir = flags.stateDir
	}
	if visited["ts-authkey-file"] {
		authKeyFile = flags.authKeyFile
	}
	if visited["ts-control-url"] {
		settings.ControlURL = flags.controlURL
	}
	if visited["ts-ephemeral"] {
		settings.Ephemeral = flags.ephemeral
	}
	if visited["tls"] {
		settings.TLS = flags.tls
	}
	if visited["listen"] {
		settings.Listen = flags.listen
	}
	if visited["ts-capability"] {
		settings.Capability = flags.capability
	}
	if visited["ts-enforce-capabilities"] {
		settings.EnforceCapabilities = flags.enforceCapabilities
	}

	if settings.Listen == "" {
		if settings.TLS {
			settings.Listen = defaultListenTLS
		} else {
			settings.Listen = defaultListenPlain
		}
	}

	if settings.Hostname == "" {
		return tailscaleSettings{}, errors.New("tailscale hostname must not be empty")
	}
	if settings.StateDir == "" {
		return tailscaleSettings{}, errors.New("tailscale state directory must not be empty")
	}
	resolvedCfg := config.TailscaleConfig{
		Hostname:   settings.Hostname,
		ControlURL: settings.ControlURL,
		Listen:     settings.Listen,
		Capability: settings.Capability,
	}
	if err := resolvedCfg.Validate(); err != nil {
		return tailscaleSettings{}, fmt.Errorf("tailscale: %w", err)
	}

	if authKeyFile != "" {
		key, err := readAuthKeyFile(authKeyFile)
		if err != nil {
			return tailscaleSettings{}, err
		}
		settings.AuthKey = key
	} else if getenv != nil {
		settings.AuthKey = getenv("TS_AUTHKEY")
	}

	return settings, nil
}

func readAuthKeyFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read auth key file: %w", err)
	}
	key := string(data)
	if strings.HasSuffix(key, "\n") {
		key = strings.TrimSuffix(strings.TrimSuffix(key, "\n"), "\r")
	}
	if strings.TrimSpace(key) == "" {
		return "", errors.New("auth key file is empty")
	}
	return key, nil
}

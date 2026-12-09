package config

import (
	"errors"
	"fmt"

	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/registry/internal/auth"
)

func validateAuth(cfg *AuthConfig) error {
	if err := auth.ValidateRealm(cfg.Realm); err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	if cfg.Basic == nil {
		return errors.New("auth: basic must be configured")
	}
	if cfg.Basic.HtpasswdFile == "" && len(cfg.Basic.Users) == 0 {
		return errors.New("auth.basic: at least one of htpasswd_file or users must be configured")
	}
	seen := make(map[string]bool, len(cfg.Basic.Users))
	for i, u := range cfg.Basic.Users {
		label := fmt.Sprintf("auth.basic.users[%d]", i)
		if err := auth.ValidateUsername(u.Username); err != nil {
			return fmt.Errorf("%s: %w", label, err)
		}
		if seen[u.Username] {
			return fmt.Errorf("%s: duplicate username %q", label, u.Username)
		}
		seen[u.Username] = true
		if _, err := auth.ParseHash(u.PasswordHash); err != nil {
			return fmt.Errorf("%s: user %q: %w", label, u.Username, err)
		}
	}
	return nil
}

// BasicAuthenticator builds the configured BasicAuthenticator, or returns
// (nil, nil) when authentication is not configured.
func (cfg Config) BasicAuthenticator() (*auth.BasicAuthenticator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Auth == nil {
		return nil, nil
	}
	var users []auth.User
	if cfg.Auth.Basic.HtpasswdFile != "" {
		fileUsers, err := auth.LoadHtpasswdFile(cfg.Auth.Basic.HtpasswdFile)
		if err != nil {
			return nil, fmt.Errorf("auth.basic: %w", err)
		}
		users = append(users, fileUsers...)
	}
	for _, u := range cfg.Auth.Basic.Users {
		users = append(users, auth.User{
			Username:     u.Username,
			PasswordHash: u.PasswordHash,
		})
	}
	authenticator, err := auth.NewBasicAuthenticator(cfg.Auth.Realm, users)
	if err != nil {
		return nil, fmt.Errorf("auth.basic: %w", err)
	}
	return authenticator, nil
}

// Authorizer builds the configured OCI HTTP authorizer, or returns (nil, nil)
// when authentication is not configured.
func (cfg Config) Authorizer() (ociserver.Authorizer, error) {
	authenticator, err := cfg.BasicAuthenticator()
	if err != nil || authenticator == nil {
		return nil, err
	}
	return authenticator, nil
}

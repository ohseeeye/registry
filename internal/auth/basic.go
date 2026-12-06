package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/ohseeeye/oci/ociserver"
	"golang.org/x/crypto/bcrypt"
)

const (
	defaultRealm     = "registry"
	unauthorizedBody = `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`
)

// Principal identifies an authenticated caller attached to a request context.
type Principal struct {
	Username string
}

type principalContextKey struct{}

// WithPrincipal returns a copy of ctx carrying p.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, p)
}

// PrincipalFromContext returns the Principal stored on ctx, if any.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(Principal)
	return p, ok
}

// User pairs a username with a supported password hash string.
type User struct {
	Username     string
	PasswordHash string
}

// ValidateUsername checks that username is non-empty and contains no ':',
// whitespace, or control characters.
func ValidateUsername(username string) error {
	if username == "" {
		return errors.New("username must not be empty")
	}
	for _, r := range username {
		if r == ':' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid username %q: must not contain ':', whitespace, or control characters", username)
		}
	}
	return nil
}

// ValidateRealm checks that realm is safe for a quoted WWW-Authenticate header
// parameter. An empty realm is allowed and defaults to "registry".
func ValidateRealm(realm string) error {
	if strings.ContainsAny(realm, "\"\\\r\n") {
		return fmt.Errorf("invalid realm %q: must not contain quotes, backslashes, or line breaks", realm)
	}
	for _, r := range realm {
		if unicode.IsControl(r) {
			return fmt.Errorf("invalid realm %q: must not contain control characters", realm)
		}
	}
	return nil
}

// BasicAuthenticator verifies HTTP Basic credentials against a static user set.
// It implements ociserver.Authorizer.
type BasicAuthenticator struct {
	realm     string
	challenge string
	users     map[string]Verifier
	dummy     Verifier
}

var _ ociserver.Authorizer = (*BasicAuthenticator)(nil)

// NewBasicAuthenticator validates realm and users and precomputes a dummy hash
// used when verifying unknown usernames.
func NewBasicAuthenticator(realm string, users []User) (*BasicAuthenticator, error) {
	if realm == "" {
		realm = defaultRealm
	}
	if err := ValidateRealm(realm); err != nil {
		return nil, err
	}
	if len(users) == 0 {
		return nil, errors.New("at least one user is required")
	}
	verifiers := make(map[string]Verifier, len(users))
	for _, u := range users {
		if err := ValidateUsername(u.Username); err != nil {
			return nil, err
		}
		if _, exists := verifiers[u.Username]; exists {
			return nil, fmt.Errorf("duplicate username %q", u.Username)
		}
		v, err := ParseHash(u.PasswordHash)
		if err != nil {
			return nil, fmt.Errorf("user %q: %w", u.Username, err)
		}
		verifiers[u.Username] = v
	}
	dummyHash, err := HashBcrypt("dummy-password", bcrypt.DefaultCost)
	if err != nil {
		return nil, fmt.Errorf("initialize dummy verifier: %w", err)
	}
	dummy, err := ParseHash(dummyHash)
	if err != nil {
		return nil, fmt.Errorf("parse dummy verifier: %w", err)
	}
	return &BasicAuthenticator{
		realm:     realm,
		challenge: fmt.Sprintf(`Basic realm="%s"`, realm),
		users:     verifiers,
		dummy:     dummy,
	}, nil
}

// Authorize implements ociserver.Authorizer, verifying HTTP Basic credentials
// and attaching the authenticated Principal to the request context on success.
func (a *BasicAuthenticator) Authorize(w http.ResponseWriter, r *http.Request, _, _ string, next http.Handler) {
	username, password, ok := r.BasicAuth()
	if !ok {
		writeUnauthorized(w, a.challenge)
		return
	}
	verifier, exists := a.users[username]
	if !exists {
		_ = a.dummy.Verify(password)
		writeUnauthorized(w, a.challenge)
		return
	}
	if !verifier.Verify(password) {
		writeUnauthorized(w, a.challenge)
		return
	}
	ctx := WithPrincipal(r.Context(), Principal{Username: username})
	next.ServeHTTP(w, r.WithContext(ctx))
}

// Middleware wraps an http.Handler with HTTP Basic authentication.
func (a *BasicAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.Authorize(w, r, "", "", next)
	})
}

func writeUnauthorized(w http.ResponseWriter, challenge string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(unauthorizedBody))
}

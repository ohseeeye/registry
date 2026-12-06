package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/oci/pkg/ociref"
	"github.com/ohseeeye/registry/internal/config"
	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

const deniedErrorBody = `{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}`

// WhoIsClient resolves Tailscale peer identity and capabilities for an incoming
// connection's remote address. *local.Client satisfies this interface.
type WhoIsClient interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

var _ WhoIsClient = (*local.Client)(nil)

// PeerIdentity captures the authenticated Tailscale peer resolved via WhoIs.
type PeerIdentity struct {
	LoginName   string
	DisplayName string
	NodeName    string
	NodeID      string
	Tags        []string
}

type peerIdentityContextKey struct{}

// WithPeerIdentity returns a derived context carrying the Tailscale peer identity.
func WithPeerIdentity(ctx context.Context, id PeerIdentity) context.Context {
	return context.WithValue(ctx, peerIdentityContextKey{}, id)
}

// PeerIdentityFromContext retrieves the Tailscale peer identity attached by
// Authorizer.Middleware, if present.
func PeerIdentityFromContext(ctx context.Context) (PeerIdentity, bool) {
	id, ok := ctx.Value(peerIdentityContextKey{}).(PeerIdentity)
	return id, ok
}

func peerIdentityFromWhoIs(who *apitype.WhoIsResponse) PeerIdentity {
	var id PeerIdentity
	if who.UserProfile != nil {
		id.LoginName = who.UserProfile.LoginName
		id.DisplayName = who.UserProfile.DisplayName
	}
	if who.Node != nil {
		id.NodeName = strings.TrimSuffix(who.Node.Name, ".")
		if id.NodeName == "" {
			id.NodeName = who.Node.ComputedName
		}
		if who.Node.StableID != "" {
			id.NodeID = string(who.Node.StableID)
		} else if who.Node.ID != 0 {
			id.NodeID = strconv.FormatInt(int64(who.Node.ID), 10)
		}
		id.Tags = slices.Clone(who.Node.Tags)
	}
	return id
}

// CapabilityRule describes one entry in the Tailscale app capability grant array.
//
// Supported roles expand to action sets:
//   - "reader": pull, catalog
//   - "writer": pull, push, catalog
//   - "admin":  pull, push, delete, catalog
//
// Supported actions are "pull", "push", "delete", and "catalog". When both role
// and actions are provided, their permitted actions are unioned.
//
// When repos is omitted (nil), it defaults to ["**"] so rules such as
// {"role": "admin"} or {"actions": ["pull"]} apply across all repositories.
// An explicit empty list ("repos": []) matches no repositories.
type CapabilityRule struct {
	Repos   []string `json:"repos,omitempty"`
	Actions []string `json:"actions,omitempty"`
	Role    string   `json:"role,omitempty"`
}

type ociAction uint8

const (
	actionPull ociAction = 1 << iota
	actionPush
	actionDelete
	actionCatalog
	actionDiscover
)

type accessCheck struct {
	action ociAction
	repo   string
}

type parsedRule struct {
	actions ociAction
	repos   []string
}

func parseCapabilityRule(raw tailcfg.RawMessage) (parsedRule, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()

	var rule CapabilityRule
	if err := dec.Decode(&rule); err != nil {
		return parsedRule{}, fmt.Errorf("decode capability rule: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return parsedRule{}, errors.New("capability rule contains trailing data")
	}

	var actions ociAction
	switch rule.Role {
	case "":
	case "reader":
		actions |= actionPull | actionCatalog
	case "writer":
		actions |= actionPull | actionPush | actionCatalog
	case "admin":
		actions |= actionPull | actionPush | actionDelete | actionCatalog
	default:
		return parsedRule{}, fmt.Errorf("unknown role %q", rule.Role)
	}

	for _, name := range rule.Actions {
		switch name {
		case "pull":
			actions |= actionPull
		case "push":
			actions |= actionPush
		case "delete":
			actions |= actionDelete
		case "catalog":
			actions |= actionCatalog
		default:
			return parsedRule{}, fmt.Errorf("unknown action %q", name)
		}
	}
	if actions == 0 {
		return parsedRule{}, errors.New("capability rule grants no actions")
	}

	var repos []string
	if rule.Repos == nil {
		repos = []string{"**"}
	} else {
		repos = make([]string, len(rule.Repos))
		for i, pattern := range rule.Repos {
			if err := config.ValidateRepositoryPattern(pattern); err != nil {
				return parsedRule{}, fmt.Errorf("invalid repository glob %q: %w", pattern, err)
			}
			repos[i] = pattern
		}
	}

	return parsedRule{actions: actions, repos: repos}, nil
}

func (r parsedRule) canGrantAnything() bool {
	if r.actions&actionCatalog != 0 {
		return true
	}
	return r.actions&(actionPull|actionPush|actionDelete) != 0 && len(r.repos) > 0
}

func (r parsedRule) allows(check accessCheck) bool {
	if check.action == actionDiscover {
		return r.canGrantAnything()
	}
	if r.actions&check.action == 0 {
		return false
	}
	if check.action == actionCatalog {
		return true
	}
	for _, pattern := range r.repos {
		if config.MatchRepository(pattern, check.repo) {
			return true
		}
	}
	return false
}

// Authorizer authenticates Tailscale peers via WhoIs and optionally enforces
// Tailscale ACL app capability grants on OCI /v2 requests. It implements
// ociserver.Authorizer.
type Authorizer struct {
	client              WhoIsClient
	capKey              tailcfg.PeerCapability
	enforceCapabilities bool
	logger              *slog.Logger
}

var _ ociserver.Authorizer = (*Authorizer)(nil)

// NewAuthorizer constructs a Tailscale WhoIs authorizer. If capKey is empty, it
// defaults to config.DefaultTailscaleCapability.
func NewAuthorizer(client WhoIsClient, capKey string, enforceCapabilities bool, logger *slog.Logger) (*Authorizer, error) {
	if client == nil {
		return nil, errors.New("whois client must not be nil")
	}
	if capKey == "" {
		capKey = config.DefaultTailscaleCapability
	}
	if err := config.ValidateTailscaleCapability(capKey); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Authorizer{
		client:              client,
		capKey:              tailcfg.PeerCapability(capKey),
		enforceCapabilities: enforceCapabilities,
		logger:              logger,
	}, nil
}

// Authorize implements ociserver.Authorizer, authenticating incoming requests
// via Tailscale WhoIs, attaching PeerIdentity to the request context, and
// enforcing capability grants when configured.
func (a *Authorizer) Authorize(w http.ResponseWriter, r *http.Request, repo, _ string, next http.Handler) {
	who, err := a.client.WhoIs(r.Context(), r.RemoteAddr)
	if err != nil || who == nil {
		a.logger.WarnContext(r.Context(), "tailscale whois failed", "remote_addr", r.RemoteAddr, "error", err)
		writeDenied(w)
		return
	}

	peer := peerIdentityFromWhoIs(who)
	r = r.WithContext(WithPeerIdentity(r.Context(), peer))

	if !a.enforceCapabilities {
		next.ServeHTTP(w, r)
		return
	}

	checks, ok := parseOCIRequest(r, repo)
	if !ok {
		a.logger.WarnContext(r.Context(), "tailscale request denied: unrecognized OCI endpoint",
			"peer", peer.LoginName, "node", peer.NodeName, "method", r.Method, "path", r.URL.Path)
		writeDenied(w)
		return
	}

	rules := a.parseRules(r.Context(), peer, who.CapMap[a.capKey])
	if !rulesPermitAll(rules, checks) {
		a.logger.WarnContext(r.Context(), "tailscale request denied: insufficient capability",
			"peer", peer.LoginName, "node", peer.NodeName, "method", r.Method, "path", r.URL.Path, "capability", string(a.capKey))
		writeDenied(w)
		return
	}

	next.ServeHTTP(w, r)
}

// Middleware wraps an http.Handler with Tailscale WhoIs authentication and
// optional capability enforcement.
func (a *Authorizer) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.Authorize(w, r, "", "", next)
	})
}

func (a *Authorizer) parseRules(ctx context.Context, peer PeerIdentity, rawRules []tailcfg.RawMessage) []parsedRule {
	if len(rawRules) == 0 {
		return nil
	}
	rules := make([]parsedRule, 0, len(rawRules))
	for i, raw := range rawRules {
		rule, err := parseCapabilityRule(raw)
		if err != nil {
			a.logger.WarnContext(ctx, "ignoring invalid tailscale capability rule",
				"peer", peer.LoginName, "node", peer.NodeName, "capability", string(a.capKey), "index", i, "error", err)
			continue
		}
		rules = append(rules, rule)
	}
	return rules
}

func rulesPermitAll(rules []parsedRule, checks []accessCheck) bool {
	if len(checks) == 0 || len(rules) == 0 {
		return false
	}
	for _, check := range checks {
		permitted := false
		for _, rule := range rules {
			if rule.allows(check) {
				permitted = true
				break
			}
		}
		if !permitted {
			return false
		}
	}
	return true
}

func parseOCIRequest(r *http.Request, routedRepo string) ([]accessCheck, bool) {
	path := r.URL.Path
	if path == "/v2/" {
		if routedRepo == "" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			return []accessCheck{{action: actionDiscover}}, true
		}
		return nil, false
	}
	if path == "/v2/_catalog" {
		if routedRepo == "" && r.Method == http.MethodGet {
			return []accessCheck{{action: actionCatalog}}, true
		}
		return nil, false
	}
	rest, ok := strings.CutPrefix(path, "/v2/")
	if !ok || rest == "" {
		return nil, false
	}

	if routedRepo != "" {
		if !ociref.IsValidRepository(routedRepo) {
			return nil, false
		}
		suffix, ok := strings.CutPrefix(rest, routedRepo+"/")
		if !ok {
			return nil, false
		}
		return parseRepoOperation(r, routedRepo, suffix)
	}

	// Fallback when invoked as standalone HTTP middleware without ociserver
	// path parameters: infer the repository and operation suffix from the path.
	if repo, ok := strings.CutSuffix(rest, "/blobs/uploads/"); ok {
		if !ociref.IsValidRepository(repo) {
			return nil, false
		}
		return parseRepoOperation(r, repo, "blobs/uploads/")
	}
	parts := strings.Split(rest, "/")
	n := len(parts)
	switch {
	case n >= 4 && parts[n-3] == "blobs" && parts[n-2] == "uploads" && parts[n-1] != "":
		repo := strings.Join(parts[:n-3], "/")
		if !ociref.IsValidRepository(repo) {
			return nil, false
		}
		return parseRepoOperation(r, repo, "blobs/uploads/"+parts[n-1])
	case n >= 4 && parts[n-3] == "_oci" && parts[n-2] == "tag-history" && parts[n-1] != "":
		repo := strings.Join(parts[:n-3], "/")
		if !ociref.IsValidRepository(repo) {
			return nil, false
		}
		return parseRepoOperation(r, repo, "_oci/tag-history/"+parts[n-1])
	case n >= 3 && (parts[n-2] == "tags" || parts[n-2] == "manifests" || parts[n-2] == "blobs" || parts[n-2] == "referrers") && parts[n-1] != "":
		repo := strings.Join(parts[:n-2], "/")
		if !ociref.IsValidRepository(repo) {
			return nil, false
		}
		return parseRepoOperation(r, repo, parts[n-2]+"/"+parts[n-1])
	default:
		return nil, false
	}
}

func parseRepoOperation(r *http.Request, repo, suffix string) ([]accessCheck, bool) {
	// Start upload or cross-repo blob mount: POST /v2/<repo>/blobs/uploads/
	if suffix == "blobs/uploads/" {
		if r.Method != http.MethodPost {
			return nil, false
		}
		checks := []accessCheck{{action: actionPush, repo: repo}}
		q := r.URL.Query()
		if mount, from := q.Get("mount"), q.Get("from"); mount != "" && from != "" {
			if !ociref.IsValidRepository(from) {
				return nil, false
			}
			checks = append(checks, accessCheck{action: actionPull, repo: from})
		}
		return checks, true
	}

	// Upload session operations: /v2/<repo>/blobs/uploads/<session>
	if session, ok := strings.CutPrefix(suffix, "blobs/uploads/"); ok && session != "" && !strings.Contains(session, "/") {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPatch, http.MethodPut, http.MethodDelete:
			return []accessCheck{{action: actionPush, repo: repo}}, true
		default:
			return nil, false
		}
	}

	// Tag history extension: /v2/<repo>/_oci/tag-history/<tag>
	if tag, ok := strings.CutPrefix(suffix, "_oci/tag-history/"); ok && tag != "" && !strings.Contains(tag, "/") {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			return []accessCheck{{action: actionPull, repo: repo}}, true
		default:
			return nil, false
		}
	}

	// Tags list: /v2/<repo>/tags/list
	if suffix == "tags/list" {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			return []accessCheck{{action: actionPull, repo: repo}}, true
		default:
			return nil, false
		}
	}

	// Manifests: /v2/<repo>/manifests/<ref>
	if ref, ok := strings.CutPrefix(suffix, "manifests/"); ok && ref != "" && !strings.Contains(ref, "/") {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			return []accessCheck{{action: actionPull, repo: repo}}, true
		case http.MethodPut:
			return []accessCheck{{action: actionPush, repo: repo}}, true
		case http.MethodDelete:
			return []accessCheck{{action: actionDelete, repo: repo}}, true
		default:
			return nil, false
		}
	}

	// Blobs: /v2/<repo>/blobs/<digest>
	if digest, ok := strings.CutPrefix(suffix, "blobs/"); ok && digest != "" && digest != "uploads" && !strings.Contains(digest, "/") {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			return []accessCheck{{action: actionPull, repo: repo}}, true
		case http.MethodDelete:
			return []accessCheck{{action: actionDelete, repo: repo}}, true
		default:
			return nil, false
		}
	}

	// Referrers: /v2/<repo>/referrers/<digest>
	if digest, ok := strings.CutPrefix(suffix, "referrers/"); ok && digest != "" && !strings.Contains(digest, "/") {
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			return []accessCheck{{action: actionPull, repo: repo}}, true
		default:
			return nil, false
		}
	}

	return nil, false
}

func writeDenied(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, deniedErrorBody)
}

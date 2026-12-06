package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ociserver"
	"github.com/ohseeeye/registry/internal/config"
	"github.com/ohseeeye/registry/internal/server"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type mockWhoIsClient struct {
	fn func(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

func (m mockWhoIsClient) WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
	return m.fn(ctx, remoteAddr)
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func peerWhoIs(login, node string, capKey string, rawRules ...string) *apitype.WhoIsResponse {
	who := &apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			ID:       42,
			StableID: "node-stable-42",
			Name:     node + ".example.ts.net.",
			Tags:     []string{"tag:dev"},
		},
		UserProfile: &tailcfg.UserProfile{
			LoginName:   login,
			DisplayName: "Display " + login,
		},
	}
	if capKey != "" && len(rawRules) > 0 {
		msgs := make([]tailcfg.RawMessage, len(rawRules))
		for i, r := range rawRules {
			msgs[i] = tailcfg.RawMessage(r)
		}
		who.CapMap = tailcfg.PeerCapMap{
			tailcfg.PeerCapability(capKey): msgs,
		}
	}
	return who
}

func assertDeniedResponse(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d; want 403 (body=%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Docker-Distribution-Api-Version"); got != "registry/2.0" {
		t.Fatalf("Docker-Distribution-Api-Version = %q; want registry/2.0", got)
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q; want application/json", got)
	}
	if got := rec.Body.String(); got != deniedErrorBody {
		t.Fatalf("body = %q; want %q", got, deniedErrorBody)
	}
}

func TestNewAuthorizerValidation(t *testing.T) {
	client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
		return nil, nil
	}}
	if _, err := NewAuthorizer(nil, "", false, testLogger()); err == nil {
		t.Fatal("expected error for nil WhoIs client")
	}
	if _, err := NewAuthorizer(client, "invalid-cap", true, testLogger()); err == nil {
		t.Fatal("expected error for invalid capability key")
	}
	auth, err := NewAuthorizer(client, "", true, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if auth.capKey != tailcfg.PeerCapability(config.DefaultTailscaleCapability) {
		t.Fatalf("default capKey = %q; want %q", auth.capKey, config.DefaultTailscaleCapability)
	}
}

func TestAuthorizerOpenMode(t *testing.T) {
	t.Run("allows valid peer and attaches identity", func(t *testing.T) {
		var gotRemote string
		client := mockWhoIsClient{fn: func(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
			gotRemote = remoteAddr
			return peerWhoIs("alice@example.com", "laptop", ""), nil
		}}
		auth, err := NewAuthorizer(client, "", false, testLogger())
		if err != nil {
			t.Fatal(err)
		}

		var gotPeer PeerIdentity
		var hasPeer bool
		h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPeer, hasPeer = PeerIdentityFromContext(r.Context())
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodPut, "/v2/team/app/manifests/latest", nil)
		req.RemoteAddr = "100.64.0.10:54321"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; want 200", rec.Code)
		}
		if gotRemote != "100.64.0.10:54321" {
			t.Fatalf("WhoIs remoteAddr = %q; want 100.64.0.10:54321", gotRemote)
		}
		if !hasPeer {
			t.Fatal("PeerIdentity missing from request context")
		}
		if gotPeer.LoginName != "alice@example.com" || gotPeer.DisplayName != "Display alice@example.com" || gotPeer.NodeName != "laptop.example.ts.net" || gotPeer.NodeID != "node-stable-42" {
			t.Fatalf("unexpected peer identity: %+v", gotPeer)
		}
	})

	t.Run("rejects whois error", func(t *testing.T) {
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return nil, errors.New("peer not found")
		}}
		auth, err := NewAuthorizer(client, "", false, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("next handler should not be called")
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
		assertDeniedResponse(t, rec)
	})

	t.Run("rejects nil whois response", func(t *testing.T) {
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return nil, nil
		}}
		auth, err := NewAuthorizer(client, "", false, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Fatal("next handler should not be called")
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
		assertDeniedResponse(t, rec)
	})
}

func TestAuthorizerEnforcedCapabilities(t *testing.T) {
	capKey := config.DefaultTailscaleCapability

	runCheck := func(t *testing.T, who *apitype.WhoIsResponse, customCapKey, method, target string) int {
		t.Helper()
		client := mockWhoIsClient{fn: func(context.Context, string) (*apitype.WhoIsResponse, error) {
			return who, nil
		}}
		auth, err := NewAuthorizer(client, customCapKey, true, testLogger())
		if err != nil {
			t.Fatal(err)
		}
		h := auth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
		if rec.Code == http.StatusForbidden {
			assertDeniedResponse(t, rec)
		}
		return rec.Code
	}

	tests := []struct {
		name   string
		who    *apitype.WhoIsResponse
		capKey string
		method string
		target string
		want   int
	}{
		{
			name:   "no capabilities denies discovery",
			who:    peerWhoIs("alice@example.com", "n1", ""),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "wrong capability key denies",
			who:    peerWhoIs("alice@example.com", "n1", "other.example/cap/registry", `{"role":"admin"}`),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "custom capability key allows",
			who:    peerWhoIs("alice@example.com", "n1", "corp.example/cap/oci", `{"role":"reader"}`),
			capKey: "corp.example/cap/oci",
			method: http.MethodGet,
			target: "/v2/library/alpine/manifests/latest",
			want:   http.StatusOK,
		},
		// Reader role
		{
			name:   "reader allows discovery GET",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows discovery HEAD",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodHead,
			target: "/v2/",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows catalog",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/_catalog",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows manifest GET",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows manifest HEAD",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodHead,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows blob GET",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/team/app/blobs/sha256:abc",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows tags list",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/team/app/tags/list",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows referrers",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/team/app/referrers/sha256:abc",
			want:   http.StatusOK,
		},
		{
			name:   "reader allows tag history",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/team/app/_oci/tag-history/latest",
			want:   http.StatusOK,
		},
		{
			name:   "reader denies upload status GET",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodGet,
			target: "/v2/team/app/blobs/uploads/sess-1",
			want:   http.StatusForbidden,
		},
		{
			name:   "reader denies upload POST",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodPost,
			target: "/v2/team/app/blobs/uploads/",
			want:   http.StatusForbidden,
		},
		{
			name:   "reader denies manifest PUT",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodPut,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusForbidden,
		},
		{
			name:   "reader denies manifest DELETE",
			who:    peerWhoIs("reader@example.com", "n1", capKey, `{"role":"reader"}`),
			method: http.MethodDelete,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusForbidden,
		},
		// Writer role
		{
			name:   "writer allows upload POST",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodPost,
			target: "/v2/team/app/blobs/uploads/",
			want:   http.StatusOK,
		},
		{
			name:   "writer allows upload GET",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodGet,
			target: "/v2/team/app/blobs/uploads/sess-1",
			want:   http.StatusOK,
		},
		{
			name:   "writer allows upload PATCH",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodPatch,
			target: "/v2/team/app/blobs/uploads/sess-1",
			want:   http.StatusOK,
		},
		{
			name:   "writer allows upload PUT",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodPut,
			target: "/v2/team/app/blobs/uploads/sess-1?digest=sha256:abc",
			want:   http.StatusOK,
		},
		{
			name:   "writer allows upload cancel DELETE",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodDelete,
			target: "/v2/team/app/blobs/uploads/sess-1",
			want:   http.StatusOK,
		},
		{
			name:   "writer allows manifest PUT",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodPut,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusOK,
		},
		{
			name:   "writer denies manifest DELETE",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodDelete,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusForbidden,
		},
		{
			name:   "writer denies blob DELETE",
			who:    peerWhoIs("writer@example.com", "n1", capKey, `{"role":"writer"}`),
			method: http.MethodDelete,
			target: "/v2/team/app/blobs/sha256:abc",
			want:   http.StatusForbidden,
		},
		// Admin role
		{
			name:   "admin allows manifest DELETE",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodDelete,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusOK,
		},
		{
			name:   "admin allows blob DELETE",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodDelete,
			target: "/v2/team/app/blobs/sha256:abc",
			want:   http.StatusOK,
		},
		// Scoped repository globs
		{
			name:   "scoped glob allows subtree match",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["team/**","library/*"],"actions":["pull","push"]}`),
			method: http.MethodPut,
			target: "/v2/team/sub/app/manifests/v1",
			want:   http.StatusOK,
		},
		{
			name:   "scoped glob allows single level match",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["team/**","library/*"],"actions":["pull","push"]}`),
			method: http.MethodGet,
			target: "/v2/library/alpine/manifests/latest",
			want:   http.StatusOK,
		},
		{
			name:   "scoped glob denies nested mismatch on single star",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["library/*"],"actions":["pull"]}`),
			method: http.MethodGet,
			target: "/v2/library/nested/alpine/manifests/latest",
			want:   http.StatusForbidden,
		},
		{
			name:   "scoped glob denies other repo",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["team/**"],"actions":["pull","push"]}`),
			method: http.MethodGet,
			target: "/v2/other/app/manifests/latest",
			want:   http.StatusForbidden,
		},
		{
			name:   "actions without catalog denies catalog",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["**"],"actions":["pull","push"]}`),
			method: http.MethodGet,
			target: "/v2/_catalog",
			want:   http.StatusForbidden,
		},
		{
			name:   "role and actions union",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["team/**"],"role":"reader","actions":["delete"]}`),
			method: http.MethodDelete,
			target: "/v2/team/app/manifests/v1",
			want:   http.StatusOK,
		},
		{
			name:   "explicit empty repos grants nothing on repo-scoped action",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":[],"actions":["pull"]}`),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "explicit empty repos with catalog allows catalog",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":[],"actions":["catalog"]}`),
			method: http.MethodGet,
			target: "/v2/_catalog",
			want:   http.StatusOK,
		},
		// Cross-repo blob mount
		{
			name: "cross-repo mount allowed across two rules",
			who: peerWhoIs("dev@example.com", "n1", capKey,
				`{"repos":["library/**"],"actions":["pull"]}`,
				`{"repos":["team/**"],"actions":["push"]}`,
			),
			method: http.MethodPost,
			target: "/v2/team/app/blobs/uploads/?mount=sha256:0123456789abcdef&from=library/alpine",
			want:   http.StatusOK,
		},
		{
			name:   "cross-repo mount denied without pull on source",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["team/**"],"actions":["pull","push"]}`),
			method: http.MethodPost,
			target: "/v2/team/app/blobs/uploads/?mount=sha256:0123456789abcdef&from=secret/base",
			want:   http.StatusForbidden,
		},
		{
			name:   "cross-repo mount denied without push on target",
			who:    peerWhoIs("dev@example.com", "n1", capKey, `{"repos":["library/**"],"actions":["pull"]}`),
			method: http.MethodPost,
			target: "/v2/team/app/blobs/uploads/?mount=sha256:0123456789abcdef&from=library/alpine",
			want:   http.StatusForbidden,
		},
		{
			name:   "cross-repo mount denied for invalid from repo",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodPost,
			target: "/v2/team/app/blobs/uploads/?mount=sha256:0123456789abcdef&from=../secret",
			want:   http.StatusForbidden,
		},
		// Invalid / malformed capability rules fail closed
		{
			name:   "invalid JSON rule denied",
			who:    peerWhoIs("bad@example.com", "n1", capKey, `{invalid`),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "null rule denied",
			who:    peerWhoIs("bad@example.com", "n1", capKey, `null`),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "unknown field typo denied (fails closed instead of matching **)",
			who:    peerWhoIs("bad@example.com", "n1", capKey, `{"repo":["team/**"],"actions":["pull"]}`),
			method: http.MethodGet,
			target: "/v2/secret/app/manifests/latest",
			want:   http.StatusForbidden,
		},
		{
			name:   "unknown role denied",
			who:    peerWhoIs("bad@example.com", "n1", capKey, `{"role":"superuser"}`),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "unknown action denied",
			who:    peerWhoIs("bad@example.com", "n1", capKey, `{"actions":["write"]}`),
			method: http.MethodGet,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "invalid glob in rule denied",
			who:    peerWhoIs("bad@example.com", "n1", capKey, `{"repos":["team/**/bad"],"actions":["pull"]}`),
			method: http.MethodGet,
			target: "/v2/team/a/bad/manifests/latest",
			want:   http.StatusForbidden,
		},
		{
			name: "valid sibling rule still works alongside invalid rule",
			who: peerWhoIs("dev@example.com", "n1", capKey,
				`{"role":"superuser"}`,
				`{"repos":["team/**"],"actions":["pull"]}`,
			),
			method: http.MethodGet,
			target: "/v2/team/app/manifests/latest",
			want:   http.StatusOK,
		},
		// Unrecognized paths and methods fail closed even for admin
		{
			name:   "POST /v2/ denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodPost,
			target: "/v2/",
			want:   http.StatusForbidden,
		},
		{
			name:   "POST /v2/_catalog denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodPost,
			target: "/v2/_catalog",
			want:   http.StatusForbidden,
		},
		{
			name:   "unknown subpath denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodGet,
			target: "/v2/team/app/unknown/endpoint",
			want:   http.StatusForbidden,
		},
		{
			name:   "GET /v2/repo/blobs/uploads/ denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodGet,
			target: "/v2/team/app/blobs/uploads/",
			want:   http.StatusForbidden,
		},
		{
			name:   "GET /v2/repo/blobs/uploads without trailing slash denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodGet,
			target: "/v2/team/app/blobs/uploads",
			want:   http.StatusForbidden,
		},
		{
			name:   "POST upload session denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodPost,
			target: "/v2/team/app/blobs/uploads/sess-1",
			want:   http.StatusForbidden,
		},
		{
			name:   "path traversal repo denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodGet,
			target: "/v2/team/../secret/manifests/latest",
			want:   http.StatusForbidden,
		},
		{
			name:   "invalid uppercase repo denied",
			who:    peerWhoIs("admin@example.com", "n1", capKey, `{"role":"admin"}`),
			method: http.MethodGet,
			target: "/v2/Team/app/manifests/latest",
			want:   http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := runCheck(t, tt.who, tt.capKey, tt.method, tt.target); got != tt.want {
				t.Fatalf("%s %s: status = %d; want %d", tt.method, tt.target, got, tt.want)
			}
		})
	}
}

func TestOCIServerIntegration(t *testing.T) {
	capKey := config.DefaultTailscaleCapability

	peers := map[string]*apitype.WhoIsResponse{
		"100.64.0.1:1000": peerWhoIs("admin@example.com", "admin-box", capKey, `{"role":"admin"}`),
		"100.64.0.2:1000": peerWhoIs("writer@example.com", "writer-box", capKey, `{"repos":["team/**"],"role":"writer"}`),
		"100.64.0.3:1000": peerWhoIs("reader@example.com", "reader-box", capKey, `{"repos":["team/**"],"role":"reader"}`),
		"100.64.0.4:1000": peerWhoIs("outsider@example.com", "other-box", ""),
	}

	client := mockWhoIsClient{fn: func(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
		who, ok := peers[remoteAddr]
		if !ok {
			return nil, errors.New("unknown peer")
		}
		return who, nil
	}}

	auth, err := NewAuthorizer(client, capKey, true, testLogger())
	if err != nil {
		t.Fatal(err)
	}

	srv, err := ociserver.New(server.WithAuthorizer(ocimem.New(), auth), &ociserver.ServerConfig{
		Logger: testLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(peerAddr, method, target string, body []byte, contentType string) *httptest.ResponseRecorder {
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req := httptest.NewRequest(method, target, rdr)
		req.RemoteAddr = peerAddr
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Outsider with no grants is denied on /v2/
	assertDeniedResponse(t, doReq("100.64.0.4:1000", http.MethodGet, "/v2/", nil, ""))

	// Unknown remote address (WhoIs error) is denied on /v2/
	assertDeniedResponse(t, doReq("192.0.2.1:9999", http.MethodGet, "/v2/", nil, ""))

	// Writer discovers /v2/
	if rec := doReq("100.64.0.2:1000", http.MethodGet, "/v2/", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("writer /v2/ status = %d; want 200", rec.Code)
	}

	// Writer cannot push outside team/**
	assertDeniedResponse(t, doReq("100.64.0.2:1000", http.MethodPost, "/v2/other/app/blobs/uploads/", nil, ""))

	// Writer uploads a config blob to team/app
	configBlob := []byte(`{"architecture":"amd64","os":"linux"}`)
	configSum := sha256.Sum256(configBlob)
	configDigest := "sha256:" + hex.EncodeToString(configSum[:])

	rec := doReq("100.64.0.2:1000", http.MethodPost, "/v2/team/app/blobs/uploads/", nil, "")
	if rec.Code != http.StatusAccepted {
		t.Fatalf("start upload status = %d; want 202 (body=%s)", rec.Code, rec.Body.String())
	}
	uploadLoc := rec.Header().Get("Location")
	if uploadLoc == "" {
		t.Fatal("missing upload Location header")
	}

	// Reader cannot inspect writer's upload session
	assertDeniedResponse(t, doReq("100.64.0.3:1000", http.MethodGet, uploadLoc, nil, ""))

	// Writer completes upload
	sep := "?"
	if strings.Contains(uploadLoc, "?") {
		sep = "&"
	}
	rec = doReq("100.64.0.2:1000", http.MethodPut, uploadLoc+sep+"digest="+configDigest, configBlob, "application/octet-stream")
	if rec.Code != http.StatusCreated {
		t.Fatalf("finish upload status = %d; want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// Writer pushes a manifest to team/app:v1
	manifestBytes, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest,
			"size":      len(configBlob),
		},
		"layers": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestSum := sha256.Sum256(manifestBytes)
	manifestDigest := "sha256:" + hex.EncodeToString(manifestSum[:])

	rec = doReq("100.64.0.2:1000", http.MethodPut, "/v2/team/app/manifests/v1", manifestBytes, "application/vnd.oci.image.manifest.v1+json")
	if rec.Code != http.StatusCreated {
		t.Fatalf("put manifest status = %d; want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// Reader can pull the manifest, blob, tags list, tag history, and catalog
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/manifests/v1", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get manifest status = %d; want 200", rec.Code)
	}
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/blobs/"+configDigest, nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get blob status = %d; want 200", rec.Code)
	}
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/tags/list", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get tags status = %d; want 200", rec.Code)
	}
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/team/app/_oci/tag-history/v1", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get tag history status = %d; want 200", rec.Code)
	}
	if rec := doReq("100.64.0.3:1000", http.MethodGet, "/v2/_catalog", nil, ""); rec.Code != http.StatusOK {
		t.Fatalf("reader get catalog status = %d; want 200", rec.Code)
	}
	assertDeniedResponse(t, doReq("100.64.0.4:1000", http.MethodGet, "/v2/_catalog", nil, ""))

	// Writer can cross-repo mount from team/app to team/copy (has pull+push on team/**)
	rec = doReq("100.64.0.2:1000", http.MethodPost, "/v2/team/copy/blobs/uploads/?mount="+configDigest+"&from=team/app", nil, "")
	if rec.Code != http.StatusCreated {
		t.Fatalf("writer cross-repo mount status = %d; want 201 (body=%s)", rec.Code, rec.Body.String())
	}

	// Writer cannot cross-repo mount from other/secret (lacks pull on other/secret)
	assertDeniedResponse(t, doReq("100.64.0.2:1000", http.MethodPost, "/v2/team/copy/blobs/uploads/?mount="+configDigest+"&from=other/secret", nil, ""))

	// Writer cannot delete manifest
	assertDeniedResponse(t, doReq("100.64.0.2:1000", http.MethodDelete, "/v2/team/app/manifests/"+manifestDigest, nil, ""))

	// Admin can delete manifest
	if rec := doReq("100.64.0.1:1000", http.MethodDelete, "/v2/team/app/manifests/"+manifestDigest, nil, ""); rec.Code != http.StatusAccepted {
		t.Fatalf("admin delete manifest status = %d; want 202 (body=%s)", rec.Code, rec.Body.String())
	}
}

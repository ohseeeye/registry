package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ociui"
	"github.com/ohseeeye/registry/internal/auth"
	"golang.org/x/crypto/bcrypt"
)

func TestGracefulShutdownDrainsRequests(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			t.Error("active request canceled during graceful shutdown")
		}
		_, _ = io.WriteString(w, "finished")
	})
	done := make(chan error, 1)
	go func() { done <- serve(ctx, listener, handler, 5*time.Second) }()
	client := &http.Client{Timeout: 5 * time.Second}
	response := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://" + listener.Addr().String())
		if err == nil {
			defer resp.Body.Close()
			var body []byte
			body, err = io.ReadAll(resp.Body)
			if err == nil && string(body) != "finished" {
				err = errors.New("response did not complete")
			}
		}
		response <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	cancel()
	select {
	case err := <-done:
		t.Fatalf("server returned before active request finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	release <- struct{}{}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down")
	}
	if err := <-response; err != nil {
		t.Fatal(err)
	}
}

func TestShutdownTimeoutClosesConnections(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	finished := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(finished)
	})
	done := make(chan error, 1)
	go func() { done <- serve(ctx, listener, handler, 20*time.Millisecond) }()
	client := &http.Client{Timeout: 5 * time.Second}
	response := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://" + listener.Addr().String())
		if resp != nil {
			resp.Body.Close()
		}
		response <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v; want shutdown deadline error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not enforce shutdown timeout")
	}
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("request connection was not closed")
	}
	if err := <-response; err == nil {
		t.Fatal("client unexpectedly completed its request")
	}
}

func TestRunRejectsInvalidTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{0, -time.Second} {
		if err := Run(context.Background(), "127.0.0.1:0", ocimem.New(), timeout); err == nil {
			t.Fatalf("accepted timeout %v", timeout)
		}
	}
}

func TestRunReportsListenFailure(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := Run(context.Background(), listener.Addr().String(), ocimem.New(), time.Second); err == nil {
		t.Fatal("expected an error for an occupied address")
	}
}

func TestServeRejectsInvalidTimeout(t *testing.T) {
	for _, timeout := range []time.Duration{0, -time.Second} {
		if err := Serve(context.Background(), nil, ocimem.New(), timeout, nil); err == nil {
			t.Fatalf("Serve accepted timeout %v", timeout)
		}
	}
}

func TestHandlerAuthorizer(t *testing.T) {
	hash, err := auth.HashBcrypt("s3cr3t", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewBasicAuthenticator("my-registry", []auth.User{
		{Username: "alice", PasswordHash: hash},
	})
	if err != nil {
		t.Fatal(err)
	}

	handler, err := newHandler(ocimem.New(), &Options{Authorizer: authenticator})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated /v2/ is rejected with OCI UNAUTHORIZED challenge.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ without auth: got %d; want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != `Basic realm="my-registry"` {
		t.Fatalf("WWW-Authenticate = %q", got)
	}

	// Authenticated /v2/ and /v2/_catalog succeed.
	for _, target := range []string{"/v2/", "/v2/_catalog"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.SetBasicAuth("alice", "s3cr3t")
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s with auth: got %d; want 200", target, rec.Code)
		}
	}

	// Unauthenticated OCI routes (including /v2/_catalog and tag history) are rejected.
	for _, target := range []string{"/v2/_catalog", "/v2/app/tags/list", "/v2/app/_oci/tag-history/latest"} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s without auth: got %d; want 401", target, rec.Code)
		}
	}

	// Authenticated OCI route passes through to the registry handler.
	req := httptest.NewRequest(http.MethodGet, "/v2/app/tags/list", nil)
	req.SetBasicAuth("alice", "s3cr3t")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		t.Fatalf("GET /v2/app/tags/list with auth returned 401")
	}

	// Nil Options leaves /v2/ unauthenticated.
	openHandler, err := newHandler(ocimem.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	openHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v2/ without authorizer: got %d; want 200", rec.Code)
	}
}

func TestHandlerUIRoutingAndAuth(t *testing.T) {
	hash, err := auth.HashBcrypt("s3cr3t", bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := auth.NewBasicAuthenticator("my-registry", []auth.User{
		{Username: "alice", PasswordHash: hash},
	})
	if err != nil {
		t.Fatal(err)
	}

	backend := ocimem.New()
	ui := ociui.NewWithOptions(backend, &ociui.Options{
		Authenticate: authenticator.VerifyCredentials,
	})
	handler, err := newHandler(backend, &Options{
		Authorizer: authenticator,
		UIHandler:  ui,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Unauthenticated UI root redirects to /_login instead of exposing catalog.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/_login" {
		t.Fatalf("GET / without session: code=%d location=%q; want 303 /_login", rec.Code, rec.Header().Get("Location"))
	}

	// Login page renders cleanly.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/_login", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /_login: code=%d; want 200", rec.Code)
	}

	// /v2/... routes remain strictly owned by ociserver (401 Basic, never /_login).
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("GET /v2/ without auth: code=%d; want 401", rec.Code)
	}

	// Unknown /v2/... path must not fall through to ociui.
	req := httptest.NewRequest(http.MethodGet, "/v2/does-not-exist", nil)
	req.SetBasicAuth("alice", "s3cr3t")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /v2/does-not-exist: code=%d; want 404", rec.Code)
	}

	// Without UIHandler (UI disabled), GET / returns 404.
	noUIHandler, err := newHandler(ocimem.New(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	noUIHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET / with UI disabled: code=%d; want 404", rec.Code)
	}
}

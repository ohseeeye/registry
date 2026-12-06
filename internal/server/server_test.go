package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ocimem"
	"github.com/ohseeeye/oci/ociserver"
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

type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

type dummyAddr string

func (a dummyAddr) Network() string { return "pipe" }
func (a dummyAddr) String() string  { return string(a) }

func (l *pipeListener) Addr() net.Addr { return dummyAddr("pipe:443") }

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = client.Close()
		_ = server.Close()
		return nil, ctx.Err()
	}
}

func TestServeRejectsInvalidInputs(t *testing.T) {
	if err := Serve(context.Background(), newPipeListener(), ocimem.New(), 0, nil); err == nil {
		t.Fatal("expected error for non-positive timeout")
	}
	if err := Serve(context.Background(), nil, ocimem.New(), time.Second, nil); err == nil {
		t.Fatal("expected error for nil listener")
	}
}

type authorizerFunc func(w http.ResponseWriter, r *http.Request, repo, reference string, next http.Handler)

func (f authorizerFunc) Authorize(w http.ResponseWriter, r *http.Request, repo, reference string, next http.Handler) {
	f(w, r, repo, reference, next)
}

func TestServeAppliesAuthorizer(t *testing.T) {
	listener := newPipeListener()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	authCalled := make(chan struct{}, 1)
	opts := &Options{
		Authorizer: authorizerFunc(func(w http.ResponseWriter, r *http.Request, _, _ string, next http.Handler) {
			select {
			case authCalled <- struct{}{}:
			default:
			}
			if r.Header.Get("X-Allow") != "yes" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		}),
	}

	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, listener, ocimem.New(), 5*time.Second, opts)
	}()

	client := &http.Client{
		Transport: &http.Transport{DialContext: listener.DialContext},
		Timeout:   5 * time.Second,
	}

	resp, err := client.Get("http://registry/v2/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got status %d; want 403", resp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodGet, "http://registry/v2/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Allow", "yes")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got status %d; want 200", resp.StatusCode)
	}

	select {
	case <-authCalled:
	default:
		t.Fatal("authorizer was not invoked")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not shut down")
	}
}

func TestNewHandlerWithAuthorizer(t *testing.T) {
	backend := ocimem.New()
	auth := authorizerFunc(func(w http.ResponseWriter, r *http.Request, repo, reference string, next http.Handler) {
		w.Header().Set("X-Auth-Checked", "true")
		w.Header().Set("X-Auth-Repo", repo)
		w.Header().Set("X-Auth-Ref", reference)
		next.ServeHTTP(w, r)
	})
	wrapped := WithAuthorizer(backend, auth)
	if _, ok := wrapped.(ociserver.Authorizer); !ok {
		t.Fatal("WithAuthorizer result must implement ociserver.Authorizer")
	}
	if _, ok := wrapped.(oci.TagHistory); !ok {
		t.Fatal("WithAuthorizer must preserve oci.TagHistory")
	}
	if _, ok := WithAuthorizer(&oci.Funcs{}, auth).(oci.TagHistory); ok {
		t.Fatal("WithAuthorizer must not synthesize oci.TagHistory on backends without it")
	}

	h, err := newHandler(backend, &Options{Authorizer: auth})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v2/team/app/manifests/latest", nil))
	if rec.Header().Get("X-Auth-Checked") != "true" || rec.Header().Get("X-Auth-Repo") != "team/app" || rec.Header().Get("X-Auth-Ref") != "latest" {
		t.Fatalf("unexpected headers: checked=%q repo=%q ref=%q", rec.Header().Get("X-Auth-Checked"), rec.Header().Get("X-Auth-Repo"), rec.Header().Get("X-Auth-Ref"))
	}
}

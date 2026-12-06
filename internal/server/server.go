// Package server provides the HTTP lifecycle shared by the registry binaries.
package server

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/ohseeeye/oci"
	"github.com/ohseeeye/oci/ociserver"
)

// Options configures optional HTTP server behavior.
type Options struct {
	// Authorizer, when non-nil, supplies HTTP authentication and authorization
	// for built-in /v2 OCI routes via ociserver.Authorizer.
	Authorizer ociserver.Authorizer
}

type authorizedRegistry struct {
	oci.Registry
	ociserver.Authorizer
}

type authorizedHistoryRegistry struct {
	authorizedRegistry
	history oci.TagHistory
}

func (r authorizedHistoryRegistry) TagHistory(ctx context.Context, repo, tag string, params *oci.TagHistoryParameters) iter.Seq2[oci.Descriptor, error] {
	return r.history.TagHistory(ctx, repo, tag, params)
}

type authorizedRedirectRegistry struct {
	authorizedRegistry
	redirecter ociserver.Redirecter
}

func (r authorizedRedirectRegistry) Redirect(req *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	return r.redirecter.Redirect(req, desc, repo)
}

type authorizedFullRegistry struct {
	authorizedRegistry
	history    oci.TagHistory
	redirecter ociserver.Redirecter
}

func (r authorizedFullRegistry) TagHistory(ctx context.Context, repo, tag string, params *oci.TagHistoryParameters) iter.Seq2[oci.Descriptor, error] {
	return r.history.TagHistory(ctx, repo, tag, params)
}

func (r authorizedFullRegistry) Redirect(req *http.Request, desc oci.Descriptor, repo string) (bool, string, error) {
	return r.redirecter.Redirect(req, desc, repo)
}

var (
	_ ociserver.Authorizer = authorizedRegistry{}
	_ oci.TagHistory       = authorizedHistoryRegistry{}
	_ ociserver.Redirecter = authorizedRedirectRegistry{}
	_ oci.TagHistory       = authorizedFullRegistry{}
	_ ociserver.Redirecter = authorizedFullRegistry{}
)

// WithAuthorizer wraps backend to implement ociserver.Authorizer while
// preserving optional capabilities detected by ociserver.New.
func WithAuthorizer(backend oci.Registry, auth ociserver.Authorizer) oci.Registry {
	if auth == nil {
		return backend
	}
	base := authorizedRegistry{Registry: backend, Authorizer: auth}
	history, hasHistory := backend.(oci.TagHistory)
	redirecter, hasRedirecter := backend.(ociserver.Redirecter)
	switch {
	case hasHistory && hasRedirecter:
		return authorizedFullRegistry{authorizedRegistry: base, history: history, redirecter: redirecter}
	case hasHistory:
		return authorizedHistoryRegistry{authorizedRegistry: base, history: history}
	case hasRedirecter:
		return authorizedRedirectRegistry{authorizedRegistry: base, redirecter: redirecter}
	default:
		return base
	}
}

func ValidateTimeout(timeout time.Duration) error {
	if timeout <= 0 {
		return errors.New("shutdown-timeout must be positive")
	}
	return nil
}

func newHandler(backend oci.Registry, opts *Options) (http.Handler, error) {
	if opts != nil && opts.Authorizer != nil {
		backend = WithAuthorizer(backend, opts.Authorizer)
	}
	return ociserver.New(backend, &ociserver.ServerConfig{Logger: slog.Default()})
}

// Run serves the OCI API until ctx is canceled or the listener fails. A nil
// result means all active requests have finished and storage can be closed.
// On a shutdown timeout it closes connections and returns an error; callers
// should exit the process without closing storage still in use by handlers.
func Run(ctx context.Context, addr string, backend oci.Registry, timeout time.Duration) error {
	return RunWithOptions(ctx, addr, backend, timeout, nil)
}

// RunWithOptions behaves like Run while applying optional server configuration.
func RunWithOptions(ctx context.Context, addr string, backend oci.Registry, timeout time.Duration, opts *Options) error {
	if err := ValidateTimeout(timeout); err != nil {
		return err
	}
	handler, err := newHandler(backend, opts)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	slog.Info("registry listening", "address", listener.Addr().String())
	return serve(ctx, listener, handler, timeout)
}

// Serve serves the OCI API on an existing listener until ctx is canceled or
// the listener fails. It uses the same graceful draining lifecycle as Run.
func Serve(ctx context.Context, listener net.Listener, backend oci.Registry, timeout time.Duration, opts *Options) error {
	if err := ValidateTimeout(timeout); err != nil {
		return err
	}
	if listener == nil {
		return errors.New("listener must not be nil")
	}
	handler, err := newHandler(backend, opts)
	if err != nil {
		return err
	}
	if addr := listener.Addr(); addr != nil {
		slog.Info("registry listening", "address", addr.String())
	}
	return serve(ctx, listener, handler, timeout)
}

func serve(ctx context.Context, listener net.Listener, handler http.Handler, timeout time.Duration) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		// No whole-request timeout: large blob transfers may take a long time.
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case err := <-done:
		// A listener failure may leave active requests; close their connections.
		return errors.Join(err, srv.Close())
	case <-ctx.Done():
	}
	slog.Info("registry shutting down", "timeout", timeout)
	shutdown, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return errors.Join(fmt.Errorf("shutdown: %w", err), srv.Close())
	}
	if err := <-done; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

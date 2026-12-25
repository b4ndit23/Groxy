package servers

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

// Server manages the Groxy HTTP listener and its lifecycle.
type Server struct {
	addr string
	srv  *http.Server
	ln   net.Listener
	errC chan error
}

// New returns a Server configured to serve handler on addr.
func New(addr string, handler http.Handler) *Server {
	return &Server{
		addr: addr,
		srv: &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ErrorLog:          log.New(io.Discard, "", 0),
		},
		errC: make(chan error, 1),
	}
}

// Start binds the listener and serves in a goroutine. Bind errors are
// returned synchronously; serve errors are delivered on Err.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.ln = ln
	go func() {
		if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.errC <- err
		}
	}()
	return nil
}

// Err returns the channel that receives a non-nil Serve error.
func (s *Server) Err() <-chan error {
	return s.errC
}

// Addr returns the actual listener address, or the configured address before
// Start has bound a listener.
func (s *Server) Addr() string {
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.addr
}

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

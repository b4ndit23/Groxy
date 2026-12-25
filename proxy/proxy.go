package proxy

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"Groxy/auth"
	"Groxy/logger"
	"Groxy/policy"
	"Groxy/telemetry"
)

// Config configures a Proxy. A nil Target selects forward-proxy mode
// (HTTP + CONNECT); a non-nil Target selects reverse-proxy mode.
type Config struct {
	Target       *url.URL             // nil => forward proxy (HTTP + CONNECT)
	Timeout      time.Duration        // upstream dial / response-header timeout; <=0 => 30s
	Logger       *logger.Logger       // required
	Auth         auth.Authenticator   // nil => no auth check
	CustomHeader string               // "Name: value" added to every outgoing request
	ListenAddr   string               // "host:port" Groxy listens on; used for the self-loop guard
	Telemetry    *telemetry.Collector // optional; nil disables recording
	Policy       *policy.Policy       // optional; nil = no rules, never paused
}

// Proxy is an HTTP forward proxy (HTTP + CONNECT) or a reverse proxy.
type Proxy struct {
	cfg         Config
	transport   *http.Transport
	errorLog    *log.Logger
	headerName  string
	headerValue string
}

// New validates cfg and builds a Proxy with one shared Transport.
func New(cfg Config) (*Proxy, error) {
	if cfg.Logger == nil {
		return nil, fmt.Errorf("proxy: logger is required")
	}
	if cfg.Target != nil {
		switch cfg.Target.Scheme {
		case "http", "https":
		default:
			return nil, fmt.Errorf("proxy: target scheme must be http or https, got %q", cfg.Target.Scheme)
		}
		if cfg.Target.Host == "" {
			return nil, fmt.Errorf("proxy: target host is required")
		}
		target := *cfg.Target
		cfg.Target = &target
	}

	p := &Proxy{cfg: cfg, errorLog: log.New(io.Discard, "", 0)}
	if cfg.CustomHeader != "" {
		name, value, ok := strings.Cut(cfg.CustomHeader, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("proxy: malformed custom header %q (want \"Name: value\")", cfg.CustomHeader)
		}
		p.headerName = name
		p.headerValue = strings.TrimSpace(value)
	}
	if cfg.Timeout <= 0 {
		p.cfg.Timeout = 30 * time.Second
	}

	p.transport = &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		Proxy:                 nil, // ignore environment proxy variables
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: p.cfg.Timeout,
	}
	return p, nil
}

// Close closes idle keep-alive connections held by the shared Transport.
func (p *Proxy) Close() {
	p.transport.CloseIdleConnections()
}

// Handler returns the proxy HTTP handler.
func (p *Proxy) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p.cfg.Auth != nil && !p.cfg.Auth.Authenticate(r) {
			p.cfg.Logger.Warnf("proxy authentication required: %s %s", r.Method, logger.RedactQueryString(r.RequestURI))
			w.Header().Set("Proxy-Authenticate", `Basic realm="groxy"`)
			http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
			return
		}
		p.cfg.Telemetry.IncInflight()
		defer p.cfg.Telemetry.DecInflight()

		if p.cfg.Policy.Paused() {
			start := time.Now()
			http.Error(w, "groxy is paused", http.StatusServiceUnavailable)
			ev := p.pausedEvent(r)
			ev.DurationMs = time.Since(start).Milliseconds()
			p.record(ev)
			return
		}

		if p.cfg.Target != nil {
			p.serveReverse(w, r)
			return
		}
		if r.Method == http.MethodConnect {
			p.serveConnect(w, r)
			return
		}
		p.serveForward(w, r)
	})
}

// statusWriter records the first status code written through it and counts the
// bytes of response body written.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (s *statusWriter) WriteHeader(code int) {
	if s.status != 0 {
		return
	}
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) statusCode() int {
	if s.status == 0 {
		return http.StatusOK
	}
	return s.status
}

func (s *statusWriter) bytesWritten() int64 { return s.bytes }

// record stores one telemetry event and returns its assigned ID (0 when
// recording is disabled); a no-op otherwise.
func (p *Proxy) record(ev telemetry.Event) uint64 {
	if p.cfg.Telemetry == nil {
		return 0
	}
	return p.cfg.Telemetry.Record(ev)
}

// eventHost reduces an authority or URL host to a lowercase hostname without a
// port or trailing root dot, so dashboard rows and policy matching agree.
func eventHost(authority string) string {
	h := strings.TrimSpace(authority)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// pausedEvent builds the blocked event recorded when the pause switch rejects a
// request before any mode dispatch.
func (p *Proxy) pausedEvent(r *http.Request) telemetry.Event {
	ev := telemetry.Event{
		Kind:    "http",
		Method:  r.Method,
		Status:  http.StatusServiceUnavailable,
		Blocked: true,
	}
	if r.Method == http.MethodConnect {
		ev.Kind = "connect"
		if target, ok := connectTarget(r); ok {
			ev.Host = eventHost(target)
		}
		return ev
	}
	if r.URL != nil {
		ev.Path = r.URL.Path
		if r.URL.Host != "" {
			ev.Host = eventHost(r.URL.Host)
		}
	}
	if ev.Host == "" && p.cfg.Target != nil {
		ev.Host = eventHost(p.cfg.Target.Host)
	}
	if ev.Host == "" {
		ev.Host = eventHost(r.Host)
	}
	return ev
}

// errorHandler logs a forwarding failure and responds with 502.
func (p *Proxy) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	p.cfg.Logger.Errorf("proxy error: %s %s: %v", r.Method, logger.RedactURL(r.URL), err)
	http.Error(w, "bad gateway", http.StatusBadGateway)
}

// logCompleted emits the one-line INFO access log for a finished request.
func (p *Proxy) logCompleted(r *http.Request, destination string, status int, start time.Time) {
	p.cfg.Logger.Infof("%s %s %d %s", r.Method, destination, status, time.Since(start).Round(time.Millisecond))
}

// splitListenAddr parses a configured listen address ("host:port").
func splitListenAddr(addr string) (host, port string, ok bool) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil || port == "" {
		return "", "", false
	}
	return host, port, true
}

// splitHostPortDefault parses host[:port], applying defaultPort when absent.
func splitHostPortDefault(addr, defaultPort string) (host, port string, ok bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", "", false
	}
	if h, p, err := net.SplitHostPort(addr); err == nil {
		if h == "" || p == "" {
			return "", "", false
		}
		return h, p, true
	}
	h := addr
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if h == "" {
		return "", "", false
	}
	if strings.Contains(h, ":") && net.ParseIP(h) == nil {
		return "", "", false
	}
	return h, defaultPort, true
}

// normalizeHost lower-cases host and folds loopback names/addresses together.
func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.ToLower(h)
	if h == "localhost" {
		return "loopback"
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return "loopback"
	}
	return h
}

// isSelfForwardTarget reports whether host:port is this proxy's listen address.
func (p *Proxy) isSelfForwardTarget(host, port string) bool {
	lh, lp, ok := splitListenAddr(p.cfg.ListenAddr)
	if !ok {
		return false
	}
	return normalizeHost(host) == normalizeHost(lh) && port == lp
}

// isSelfConnectTarget reports whether a CONNECT target is this proxy itself.
func (p *Proxy) isSelfConnectTarget(host, port string) bool {
	lh, lp, ok := splitListenAddr(p.cfg.ListenAddr)
	if !ok {
		return false
	}
	nh := normalizeHost(host)
	if nh == normalizeHost(lh) && port == lp {
		return true
	}
	return port == lp && nh == "loopback"
}

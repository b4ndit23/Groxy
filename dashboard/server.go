// Package dashboard serves Groxy's loopback-only operator dashboard: a small
// authenticated JSON API over telemetry and policy, plus the embedded UI shell.
package dashboard

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"Groxy/logger"
	"Groxy/policy"
	"Groxy/telemetry"
)

const (
	// csp locks the page down to its own static files; inline script/style is
	// never allowed, so the token meta tag is the only injected content.
	csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	// maxActionBody bounds /api/action so a malformed client cannot balloon memory.
	maxActionBody = 64 << 10
	// sseHeartbeat keeps an idle stream alive through intermediaries.
	sseHeartbeat = 15 * time.Second
)

// Config configures a dashboard Server.
type Config struct {
	Listen       string // required, e.g. "127.0.0.1:9090"; host MUST be loopback
	Logger       *logger.Logger
	Telemetry    *telemetry.Collector
	Policy       *policy.Policy
	Mode         string // "forward" | "reverse"
	ProxyAddr    string // e.g. "127.0.0.1:8080"
	SettingsPath string // display only ("" = in-memory)
	Version      string // display only
}

// Server is an immutable, token-protected dashboard handler.
type Server struct {
	cfg        Config
	token      string
	listenPort string
	indexHTML  []byte
}

// New validates cfg and builds a Server with a fresh per-process token.
func New(cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		return nil, errors.New("dashboard: logger is required")
	}
	if cfg.Telemetry == nil {
		return nil, errors.New("dashboard: telemetry is required")
	}
	if cfg.Policy == nil {
		return nil, errors.New("dashboard: policy is required")
	}

	host, port, err := net.SplitHostPort(strings.TrimSpace(cfg.Listen))
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("dashboard: invalid listen address %q", cfg.Listen)
	}
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("dashboard: listen host %q is not loopback", host)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return nil, fmt.Errorf("dashboard: invalid listen port %q", port)
	}
	if cfg.Mode != "forward" && cfg.Mode != "reverse" {
		return nil, fmt.Errorf("dashboard: mode must be forward or reverse, got %q", cfg.Mode)
	}
	if strings.TrimSpace(cfg.ProxyAddr) == "" {
		return nil, errors.New("dashboard: proxy address is required")
	}

	indexHTML, err := staticFiles.ReadFile("static/index.html")
	if err != nil {
		return nil, fmt.Errorf("dashboard: read embedded index: %w", err)
	}

	var tokenBytes [16]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return nil, fmt.Errorf("dashboard: generate token: %w", err)
	}

	return &Server{
		cfg:        cfg,
		token:      hex.EncodeToString(tokenBytes[:]),
		listenPort: port,
		indexHTML:  indexHTML,
	}, nil
}

// Handler returns the dashboard HTTP handler.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func splitHostMaybePort(authority string) (host, port string, hasPort bool) {
	authority = strings.TrimSpace(authority)
	if h, p, err := net.SplitHostPort(authority); err == nil {
		return h, p, true
	}
	h := authority
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	return h, "", false
}

func (s *Server) hostAllowed(raw string) bool {
	host, port, hasPort := splitHostMaybePort(raw)
	if !isLoopbackHost(host) {
		return false
	}
	if hasPort && port != s.listenPort {
		return false
	}
	return true
}

func (s *Server) originAllowed(origin string) bool {
	const scheme = "http://"
	if len(origin) < len(scheme) || !strings.EqualFold(origin[:len(scheme)], scheme) {
		return false
	}
	host, port, err := net.SplitHostPort(origin[len(scheme):])
	if err != nil || host == "" || port == "" {
		return false
	}
	if port != s.listenPort {
		return false
	}
	return isLoopbackHost(host)
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")

	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	apiPath := path == "/api" || strings.HasPrefix(path, "/api/")

	if !s.hostAllowed(r.Host) {
		s.forbidden(w, apiPath, "forbidden host")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !s.originAllowed(origin) {
		s.forbidden(w, apiPath, "forbidden origin")
		return
	}

	if apiPath {
		s.serveAPI(w, r, path)
		return
	}
	switch {
	case path == "/" || path == "/index.html":
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.serveIndex(w)
	case strings.HasPrefix(path, "/static/"):
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		s.serveStatic(w, strings.TrimPrefix(path, "/static/"))
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) forbidden(w http.ResponseWriter, api bool, msg string) {
	if api {
		writeJSONError(w, http.StatusForbidden, msg)
		return
	}
	http.Error(w, msg, http.StatusForbidden)
}

type successEnvelope struct {
	OK     bool `json:"ok"`
	Result any  `json:"result"`
}

type errorEnvelope struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorEnvelope{OK: false, Error: msg})
}

func writeJSONResult(w http.ResponseWriter, result any) {
	writeJSON(w, http.StatusOK, successEnvelope{OK: true, Result: result})
}

func (s *Server) serveIndex(w http.ResponseWriter) {
	meta := `<meta name="groxy-token" content="` + s.token + `">`
	html := strings.Replace(string(s.indexHTML), "</head>", meta+"</head>", 1)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", csp)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, html)
}

func (s *Server) serveStatic(w http.ResponseWriter, name string) {
	var contentType string
	switch name {
	case "style.css":
		contentType = "text/css; charset=utf-8"
	case "app.js":
		contentType = "text/javascript; charset=utf-8"
	default:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	body, err := staticFiles.ReadFile("static/" + name)
	if err != nil {
		// The UI assets can be absent from a partial embed; keep the route and
		// content type stable so the page shell itself still loads.
		body = []byte{}
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (s *Server) tokenValid(got string) bool {
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request, path string) {
	if path == "/api/session" {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.handleSession(w)
		return
	}

	if !s.tokenValid(r.Header.Get("X-Groxy-Token")) {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	switch path {
	case "/api/stats":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		writeJSONResult(w, s.cfg.Telemetry.Snapshot())
	case "/api/requests":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleRequests(w, r)
	case "/api/tunnels":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		views := s.cfg.Telemetry.Tunnels()
		if views == nil {
			views = []telemetry.TunnelView{}
		}
		writeJSONResult(w, map[string]any{"active": views})
	case "/api/rules":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		writeJSONResult(w, rulesResponse{
			State:     s.cfg.Policy.Snapshot(),
			UAPresets: policy.UserAgentPresets(),
		})
	case "/api/action":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleAction(w, r)
	case "/api/stream":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleStream(w, r)
	default:
		writeJSONError(w, http.StatusNotFound, "not found")
	}
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method == method {
		return true
	}
	writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
	return false
}

func (s *Server) handleSession(w http.ResponseWriter) {
	writeJSONResult(w, map[string]string{
		"token":         s.token,
		"mode":          s.cfg.Mode,
		"proxy_addr":    s.cfg.ProxyAddr,
		"listen":        s.cfg.Listen,
		"settings_path": s.cfg.SettingsPath,
		"version":       s.cfg.Version,
	})
}

func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f telemetry.Filter
	if raw := q.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit <= 0 {
			writeJSONError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		f.Limit = limit
	}
	f.Host = q.Get("host")
	switch f.Kind = q.Get("kind"); f.Kind {
	case "", "http", "connect":
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid kind")
		return
	}
	switch f.Status = q.Get("status"); f.Status {
	case "", "2xx", "3xx", "4xx", "5xx", "blocked":
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid status")
		return
	}

	events := s.cfg.Telemetry.Requests(f)
	if events == nil {
		events = []telemetry.Event{}
	}
	writeJSONResult(w, map[string]any{"items": events})
}

// rulesResponse is the /api/rules payload: the policy state plus the
// User-Agent preset catalogue the dashboard picker offers.
type rulesResponse struct {
	policy.State
	UAPresets []policy.UserAgentPreset `json:"ua_presets"`
}

type actionRequest struct {
	Action    string `json:"action"`
	Confirm   bool   `json:"confirm"`
	Pattern   string `json:"pattern"`
	UserAgent string `json:"user_agent"`
}

func (s *Server) handleAction(w http.ResponseWriter, r *http.Request) {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "application/json") {
		writeJSONError(w, http.StatusBadRequest, "content type must be application/json")
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxActionBody+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(body) > maxActionBody {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}

	var req actionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if !req.Confirm {
		writeJSONError(w, http.StatusBadRequest, "confirmation required")
		return
	}

	var (
		result any
		perr   error
	)
	switch req.Action {
	case "pause":
		perr = s.cfg.Policy.SetPaused(true)
		result = s.cfg.Policy.Snapshot()
	case "resume":
		perr = s.cfg.Policy.SetPaused(false)
		result = s.cfg.Policy.Snapshot()
	case "rules.add":
		_, perr = s.cfg.Policy.AddBlock(req.Pattern)
		result = s.cfg.Policy.Snapshot()
	case "rules.remove":
		_, perr = s.cfg.Policy.RemoveBlock(req.Pattern)
		result = s.cfg.Policy.Snapshot()
	case "settings.ua":
		perr = s.cfg.Policy.SetUserAgent(req.UserAgent)
		result = s.cfg.Policy.Snapshot()
	case "log.clear":
		result = map[string]int{"cleared": s.cfg.Telemetry.ClearEvents()}
	default:
		writeJSONError(w, http.StatusBadRequest, "unknown action")
		return
	}
	if perr != nil {
		writeJSONError(w, http.StatusBadRequest, perr.Error())
		return
	}
	writeJSONResult(w, result)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}
	// Subscribe before flushing headers so no event can slip between the
	// browser seeing the stream open and the subscription being registered.
	ch, cancel := s.cfg.Telemetry.Subscribe()
	defer cancel()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ticker := time.NewTicker(sseHeartbeat)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: request\ndata: %s\n\n", data); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := io.WriteString(w, ": ping\n\n"); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

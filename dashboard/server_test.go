package dashboard

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"Groxy/logger"
	"Groxy/policy"
	"Groxy/telemetry"
)

const (
	dashTestListen = "127.0.0.1:9090"
	expectedCSP    = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

type testEnv struct {
	handler http.Handler
	tel     *telemetry.Collector
	pol     *policy.Policy
	token   string
}

type apiEnvelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	tel := telemetry.New(100)
	pol, err := policy.New("")
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	s, err := New(Config{
		Listen:       dashTestListen,
		Logger:       logger.New(io.Discard, logger.LevelError),
		Telemetry:    tel,
		Policy:       pol,
		Mode:         "forward",
		ProxyAddr:    "127.0.0.1:8080",
		SettingsPath: "",
		Version:      "test-version",
	})
	if err != nil {
		t.Fatalf("dashboard.New: %v", err)
	}
	h := s.Handler()

	req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/api/session", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session request status = %d, want 200", rec.Code)
	}
	var env apiEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode session envelope: %v", err)
	}
	var result struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(env.Result, &result); err != nil {
		t.Fatalf("decode session result: %v", err)
	}
	if !isHexToken(result.Token) {
		t.Fatalf("session token %q is not 32 hex chars", result.Token)
	}
	return &testEnv{handler: h, tel: tel, pol: pol, token: result.Token}
}

func isHexToken(tok string) bool {
	if len(tok) != 32 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (e *testEnv) request(method, path string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+dashTestListen+path, body)
	req.Header.Set("X-Groxy-Token", e.token)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) requestNoToken(method, path string, body io.Reader) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+dashTestListen+path, body)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) postAction(t *testing.T, body, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://"+dashTestListen+"/api/action", strings.NewReader(body))
	req.Header.Set("X-Groxy-Token", e.token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) apiEnvelope {
	t.Helper()
	var env apiEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope from %q: %v", rec.Body.String(), err)
	}
	return env
}

func assertJSONHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type = %q, want application/json; charset=utf-8", got)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	assertNoCORS(t, rec)
}

func assertNoCORS(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for _, header := range []string{
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials",
		"Access-Control-Allow-Headers",
		"Access-Control-Allow-Methods",
		"Access-Control-Expose-Headers",
	} {
		if got := rec.Header().Get(header); got != "" {
			t.Errorf("%s = %q, want absent", header, got)
		}
	}
}

func TestNewValidation(t *testing.T) {
	makeConfig := func() Config {
		pol, err := policy.New("")
		if err != nil {
			t.Fatalf("policy.New: %v", err)
		}
		return Config{
			Listen:    dashTestListen,
			Logger:    logger.New(io.Discard, logger.LevelError),
			Telemetry: telemetry.New(10),
			Policy:    pol,
			Mode:      "forward",
			ProxyAddr: "127.0.0.1:8080",
			Version:   "test",
		}
	}

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{name: "nil logger", mutate: func(c *Config) { c.Logger = nil }},
		{name: "nil telemetry", mutate: func(c *Config) { c.Telemetry = nil }},
		{name: "nil policy", mutate: func(c *Config) { c.Policy = nil }},
		{name: "non-loopback listen", mutate: func(c *Config) { c.Listen = "evil.example:9090" }},
		{name: "missing listen port", mutate: func(c *Config) { c.Listen = "127.0.0.1" }},
		{name: "bad listen port", mutate: func(c *Config) { c.Listen = "127.0.0.1:abc" }},
		{name: "bad mode", mutate: func(c *Config) { c.Mode = "bogus" }},
		{name: "empty proxy addr", mutate: func(c *Config) { c.ProxyAddr = "" }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := makeConfig()
			tc.mutate(&cfg)
			if _, err := New(cfg); err == nil {
				t.Fatalf("New succeeded, want error")
			}
		})
	}

	t.Run("valid config and random token", func(t *testing.T) {
		s1, err := New(makeConfig())
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		s2, err := New(makeConfig())
		if err != nil {
			t.Fatalf("New second: %v", err)
		}
		if !isHexToken(s1.token) || !isHexToken(s2.token) {
			t.Fatalf("tokens %q/%q must be 32 hex chars", s1.token, s2.token)
		}
		if s1.token == s2.token {
			t.Fatalf("two New calls produced the same token %q", s1.token)
		}
	})
}

func TestHostAllowlist(t *testing.T) {
	env := newTestEnv(t)
	allowed := []string{
		"127.0.0.1:9090",
		"localhost:9090",
		"127.0.0.1",
		"localhost",
		"[::1]:9090",
		"::1",
	}
	for _, host := range allowed {
		req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/api/session", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %q status = %d, want 200", host, rec.Code)
		}
	}

	rejected := []string{
		"evil.example:9090",
		"evil.example",
		"127.0.0.1:9999",
		"localhost:9999",
		"",
	}
	for _, host := range rejected {
		req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/api/session", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Host %q status = %d, want 403", host, rec.Code)
			continue
		}
		assertJSONHeaders(t, rec)
		got := decodeEnvelope(t, rec)
		if got.OK || got.Error != "forbidden host" {
			t.Errorf("Host %q envelope = %+v, want forbidden host", host, got)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("HTML forbidden host status = %d, want 403", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("HTML forbidden host Content-Type = %q, want text/plain", ct)
	}
	if !strings.Contains(rec.Body.String(), "forbidden host") {
		t.Errorf("HTML forbidden host body = %q, want forbidden host", rec.Body.String())
	}
}

func TestOriginCheck(t *testing.T) {
	env := newTestEnv(t)
	allowed := []string{
		"http://127.0.0.1:9090",
		"http://localhost:9090",
		"http://[::1]:9090",
	}
	for _, origin := range allowed {
		req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/api/session", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Origin %q status = %d, want 200", origin, rec.Code)
		}
		assertNoCORS(t, rec)
	}

	rejected := []string{
		"http://evil.example",
		"http://evil.example:9090",
		"http://127.0.0.1:9999",
		"https://127.0.0.1:9090",
		"http://localhost",
		"null",
	}
	for _, origin := range rejected {
		req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/api/session", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("Origin %q status = %d, want 403", origin, rec.Code)
			continue
		}
		assertJSONHeaders(t, rec)
		got := decodeEnvelope(t, rec)
		if got.OK || got.Error != "forbidden origin" {
			t.Errorf("Origin %q envelope = %+v, want forbidden origin", origin, got)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/", nil)
	req.Header.Set("Origin", "http://evil.example")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("HTML foreign origin status = %d, want 403", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("HTML foreign origin Content-Type = %q, want text/plain", ct)
	}

	req = httptest.NewRequest(http.MethodOptions, "http://"+dashTestListen+"/api/stats", nil)
	req.Header.Set("X-Groxy-Token", env.token)
	req.Header.Set("Origin", "http://127.0.0.1:9090")
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	assertNoCORS(t, rec)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("OPTIONS /api/stats status = %d, want 405", rec.Code)
	}
}

func TestTokenAuthAndSession(t *testing.T) {
	env := newTestEnv(t)

	// /api/session is open and carries the full display config.
	rec := env.requestNoToken(http.MethodGet, "/api/session", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("session status = %d, want 200", rec.Code)
	}
	assertJSONHeaders(t, rec)
	envl := decodeEnvelope(t, rec)
	if !envl.OK {
		t.Fatalf("session envelope ok = false: %s", rec.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(envl.Result, &result); err != nil {
		t.Fatalf("decode session result: %v", err)
	}
	for _, key := range []string{"token", "mode", "proxy_addr", "listen", "settings_path", "version"} {
		if _, ok := result[key]; !ok {
			t.Errorf("session result missing key %q", key)
		}
	}
	if result["token"] != env.token {
		t.Errorf("session token = %v, want %q", result["token"], env.token)
	}
	if result["mode"] != "forward" || result["proxy_addr"] != "127.0.0.1:8080" ||
		result["listen"] != dashTestListen || result["settings_path"] != "" || result["version"] != "test-version" {
		t.Errorf("session result = %v, unexpected display values", result)
	}
	// A wrong token does not lock out the open session endpoint.
	req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/api/session", nil)
	req.Header.Set("X-Groxy-Token", "wrong")
	rec2 := httptest.NewRecorder()
	env.handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Errorf("session with wrong token status = %d, want 200", rec2.Code)
	}

	// Every other API route needs the token.
	for _, tc := range []struct {
		name  string
		token string
		want  int
	}{
		{name: "missing", token: "", want: http.StatusUnauthorized},
		{name: "wrong", token: "00000000000000000000000000000000", want: http.StatusUnauthorized},
		{name: "right", token: env.token, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://"+dashTestListen+"/api/stats", nil)
			if tc.token != "" {
				req.Header.Set("X-Groxy-Token", tc.token)
			}
			rec := httptest.NewRecorder()
			env.handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			assertJSONHeaders(t, rec)
			got := decodeEnvelope(t, rec)
			if tc.want == http.StatusUnauthorized {
				if got.OK || got.Error != "unauthorized" {
					t.Errorf("envelope = %+v, want unauthorized", got)
				}
			} else if !got.OK {
				t.Errorf("envelope ok = false: %s", rec.Body.String())
			}
		})
	}
}

func TestIndexAndCSP(t *testing.T) {
	env := newTestEnv(t)
	for _, path := range []string{"/", "/index.html"} {
		rec := env.requestNoToken(http.MethodGet, path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("GET %s Content-Type = %q, want text/html; charset=utf-8", path, got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s Cache-Control = %q, want no-store", path, got)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != expectedCSP {
			t.Errorf("GET %s CSP = %q, want %q", path, got, expectedCSP)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", path, got)
		}
		assertNoCORS(t, rec)
		body := rec.Body.String()
		meta := `<meta name="groxy-token" content="` + env.token + `">`
		if !strings.Contains(body, meta) {
			t.Errorf("GET %s body missing injected meta token", path)
		}
		if !strings.Contains(body, "</head>") || !strings.Contains(body, "GROXY") {
			t.Errorf("GET %s body missing head/GROXY shell", path)
		}
		if strings.Contains(body, "{{") {
			t.Errorf("GET %s body still contains unreplaced template marker", path)
		}
	}

	rec := env.requestNoToken(http.MethodPost, "/", nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST / status = %d, want 405", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("POST / Content-Type = %q, want text/plain", ct)
	}
	rec = env.requestNoToken(http.MethodGet, "/nope", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /nope status = %d, want 404", rec.Code)
	}
}

func TestStaticFiles(t *testing.T) {
	env := newTestEnv(t)
	cases := []struct {
		path        string
		contentType string
	}{
		{path: "/static/style.css", contentType: "text/css; charset=utf-8"},
		{path: "/static/app.js", contentType: "text/javascript; charset=utf-8"},
	}
	for _, tc := range cases {
		rec := env.requestNoToken(http.MethodGet, tc.path, nil)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", tc.path, rec.Code)
			continue
		}
		if got := rec.Header().Get("Content-Type"); got != tc.contentType {
			t.Errorf("GET %s Content-Type = %q, want %q", tc.path, got, tc.contentType)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("GET %s Cache-Control = %q, want no-store", tc.path, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", tc.path, got)
		}
		assertNoCORS(t, rec)
	}

	for _, path := range []string{
		"/static/other.css",
		"/static/",
		"/static/style.css/",
		"/static/sub/app.js",
		"/static/../index.html",
	} {
		rec := env.requestNoToken(http.MethodGet, path, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", path, rec.Code)
		}
	}
	rec := env.requestNoToken(http.MethodPost, "/static/app.js", nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /static/app.js status = %d, want 405", rec.Code)
	}
}

func TestStatsShape(t *testing.T) {
	env := newTestEnv(t)
	env.tel.Record(telemetry.Event{
		Kind:       "http",
		Method:     http.MethodGet,
		Host:       "example.com",
		Path:       "/x",
		Status:     200,
		DurationMs: 5,
		BytesIn:    10,
		BytesOut:   20,
	})

	rec := env.request(http.MethodGet, "/api/stats", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	assertJSONHeaders(t, rec)
	envl := decodeEnvelope(t, rec)
	if !envl.OK {
		t.Fatalf("envelope ok = false: %s", rec.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(envl.Result, &result); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	required := []string{
		"started_at", "uptime_s", "requests_total", "requests_per_min",
		"bytes_in", "bytes_out", "blocked_total", "errors_total",
		"inflight", "tunnels_active", "tunnels_total", "top_hosts",
	}
	for _, key := range required {
		if _, ok := result[key]; !ok {
			t.Errorf("stats result missing key %q", key)
		}
	}
	if len(result) != len(required) {
		t.Errorf("stats result has %d keys, want %d: %v", len(result), len(required), result)
	}
	if result["requests_total"] != float64(1) || result["bytes_in"] != float64(10) || result["bytes_out"] != float64(20) {
		t.Errorf("stats counters = %v, want requests_total=1 bytes_in=10 bytes_out=20", result)
	}
	top, ok := result["top_hosts"].([]any)
	if !ok || len(top) != 1 {
		t.Fatalf("top_hosts = %v, want one entry", result["top_hosts"])
	}
	first, ok := top[0].(map[string]any)
	if !ok || first["host"] != "example.com" || first["count"] != float64(1) {
		t.Errorf("top_hosts[0] = %v, want example.com count 1", top[0])
	}
}

func TestRequestsFilter(t *testing.T) {
	env := newTestEnv(t)
	env.tel.Record(telemetry.Event{Kind: "http", Method: http.MethodGet, Host: "a.example", Path: "/one", Status: 200, BytesOut: 1})
	env.tel.Record(telemetry.Event{Kind: "http", Method: http.MethodGet, Host: "b.example", Path: "/two", Status: 404, BytesOut: 1})
	env.tel.Record(telemetry.Event{Kind: "connect", Method: http.MethodConnect, Host: "c.example", Path: "", Status: 200})
	env.tel.Record(telemetry.Event{Kind: "http", Method: http.MethodGet, Host: "a.example", Path: "/blocked", Status: 403, Blocked: true})

	getItems := func(t *testing.T, query string) []telemetry.Event {
		t.Helper()
		rec := env.request(http.MethodGet, "/api/requests"+query, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/requests%s status = %d, want 200", query, rec.Code)
		}
		assertJSONHeaders(t, rec)
		envl := decodeEnvelope(t, rec)
		if !envl.OK {
			t.Fatalf("envelope ok = false: %s", rec.Body.String())
		}
		var result struct {
			Items []telemetry.Event `json:"items"`
		}
		if err := json.Unmarshal(envl.Result, &result); err != nil {
			t.Fatalf("decode items: %v", err)
		}
		if result.Items == nil {
			t.Fatalf("items is null, want []")
		}
		return result.Items
	}

	t.Run("kind connect", func(t *testing.T) {
		items := getItems(t, "?kind=connect")
		if len(items) != 1 || items[0].Host != "c.example" || items[0].Kind != "connect" {
			t.Fatalf("items = %+v, want one connect event for c.example", items)
		}
	})
	t.Run("status 4xx newest first", func(t *testing.T) {
		items := getItems(t, "?status=4xx")
		if len(items) != 2 {
			t.Fatalf("items = %d, want 2", len(items))
		}
		if items[0].Path != "/blocked" || items[1].Path != "/two" {
			t.Errorf("paths = %q,%q, want /blocked,/two", items[0].Path, items[1].Path)
		}
	})
	t.Run("host substring case-insensitive", func(t *testing.T) {
		items := getItems(t, "?host=A.EXAMPLE")
		if len(items) != 2 {
			t.Fatalf("items = %d, want 2", len(items))
		}
		if items[0].Path != "/blocked" || items[1].Path != "/one" {
			t.Errorf("paths = %q,%q, want /blocked,/one", items[0].Path, items[1].Path)
		}
	})
	t.Run("kind and blocked combined", func(t *testing.T) {
		items := getItems(t, "?kind=http&status=blocked")
		if len(items) != 1 || !items[0].Blocked || items[0].Path != "/blocked" {
			t.Fatalf("items = %+v, want one blocked http event", items)
		}
	})
	t.Run("limit clamps", func(t *testing.T) {
		items := getItems(t, "?limit=1")
		if len(items) != 1 || items[0].Path != "/blocked" {
			t.Fatalf("items = %+v, want newest only /blocked", items)
		}
		items = getItems(t, "?limit=5000")
		if len(items) != 4 {
			t.Fatalf("items = %d with limit=5000, want 4", len(items))
		}
	})
	t.Run("combined host and 2xx", func(t *testing.T) {
		items := getItems(t, "?host=a.example&status=2xx")
		if len(items) != 1 || items[0].Path != "/one" {
			t.Fatalf("items = %+v, want /one only", items)
		}
	})

	bad := []string{
		"?limit=abc",
		"?limit=0",
		"?limit=-1",
		"?kind=ftp",
		"?status=6xx",
		"?kind=http&status=nope",
	}
	for _, query := range bad {
		rec := env.request(http.MethodGet, "/api/requests"+query, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("GET /api/requests%s status = %d, want 400", query, rec.Code)
			continue
		}
		assertJSONHeaders(t, rec)
		got := decodeEnvelope(t, rec)
		if got.OK || got.Error == "" {
			t.Errorf("GET /api/requests%s envelope = %+v, want error", query, got)
		}
	}
}

func TestTunnelsShape(t *testing.T) {
	env := newTestEnv(t)
	rec := env.request(http.MethodGet, "/api/tunnels", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	assertJSONHeaders(t, rec)
	envl := decodeEnvelope(t, rec)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(envl.Result, &raw); err != nil {
		t.Fatalf("decode tunnels result: %v", err)
	}
	if string(raw["active"]) == "null" {
		t.Fatalf("active is null, want []")
	}
	var active []telemetry.TunnelView
	if err := json.Unmarshal(raw["active"], &active); err != nil {
		t.Fatalf("decode active: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("active = %d, want 0", len(active))
	}

	tw := env.tel.TunnelOpen("tunnel.example", "443")
	tw.AddUp(7)
	tw.AddDown(9)
	rec = env.request(http.MethodGet, "/api/tunnels", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status with tunnel = %d, want 200", rec.Code)
	}
	envl = decodeEnvelope(t, rec)
	var result struct {
		Active []telemetry.TunnelView `json:"active"`
	}
	if err := json.Unmarshal(envl.Result, &result); err != nil {
		t.Fatalf("decode tunnels result: %v", err)
	}
	if len(result.Active) != 1 {
		t.Fatalf("active = %d, want 1", len(result.Active))
	}
	view := result.Active[0]
	if view.Host != "tunnel.example" || view.Port != "443" || view.BytesUp != 7 || view.BytesDown != 9 {
		t.Errorf("tunnel view = %+v, want host/port/bytes 7/9", view)
	}
	if view.ID == 0 || view.StartedAt.IsZero() {
		t.Errorf("tunnel view = %+v, want id and started_at", view)
	}
	env.tel.TunnelClose(tw.ID)
}

func TestRulesShape(t *testing.T) {
	env := newTestEnv(t)
	rec := env.request(http.MethodGet, "/api/rules", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	assertJSONHeaders(t, rec)
	envl := decodeEnvelope(t, rec)
	if !envl.OK {
		t.Fatalf("envelope ok = false: %s", rec.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(envl.Result, &raw); err != nil {
		t.Fatalf("decode rules result: %v", err)
	}
	if string(raw["blocked_hosts"]) == "null" {
		t.Fatalf("blocked_hosts is null, want []")
	}
	for _, key := range []string{"blocked_hosts", "user_agent", "paused"} {
		if _, ok := raw[key]; !ok {
			t.Errorf("rules result missing key %q", key)
		}
	}
	var state policy.State
	if err := json.Unmarshal(envl.Result, &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(state.BlockedHosts) != 0 || state.UserAgent != "" || state.Paused {
		t.Errorf("state = %+v, want empty defaults", state)
	}
}

func TestRulesIncludesUAPresets(t *testing.T) {
	env := newTestEnv(t)
	rec := env.request(http.MethodGet, "/api/rules", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	envl := decodeEnvelope(t, rec)
	if !envl.OK {
		t.Fatalf("envelope ok = false: %s", rec.Body.String())
	}
	var payload struct {
		UAPresets []policy.UserAgentPreset `json:"ua_presets"`
	}
	if err := json.Unmarshal(envl.Result, &payload); err != nil {
		t.Fatalf("decode rules result: %v", err)
	}
	want := policy.UserAgentPresets()
	if len(payload.UAPresets) != len(want) || len(payload.UAPresets) != 13 {
		t.Fatalf("ua_presets len = %d, want %d", len(payload.UAPresets), len(want))
	}
	for i, p := range payload.UAPresets {
		if p.Label != want[i].Label || p.Value != want[i].Value {
			t.Errorf("ua_presets[%d] = %+v, want %+v", i, p, want[i])
		}
	}
	// The additive key must not break clients decoding policy.State directly.
	var state policy.State
	if err := json.Unmarshal(envl.Result, &state); err != nil {
		t.Fatalf("decode rules result as policy.State: %v", err)
	}
}

func decodeState(t *testing.T, envl apiEnvelope) policy.State {
	t.Helper()
	if !envl.OK {
		t.Fatalf("envelope ok = false")
	}
	var state policy.State
	if err := json.Unmarshal(envl.Result, &state); err != nil {
		t.Fatalf("decode policy state: %v", err)
	}
	if state.BlockedHosts == nil {
		t.Fatalf("state.blocked_hosts is null, want []")
	}
	return state
}

func TestActionEndpoint(t *testing.T) {
	env := newTestEnv(t)

	t.Run("confirmation required", func(t *testing.T) {
		for _, body := range []string{
			`{"action":"pause"}`,
			`{"action":"pause","confirm":false}`,
			`{"action":"log.clear","confirm":false}`,
		} {
			rec := env.postAction(t, body, "application/json")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s status = %d, want 400", body, rec.Code)
			}
			assertJSONHeaders(t, rec)
			got := decodeEnvelope(t, rec)
			if got.OK || got.Error != "confirmation required" {
				t.Errorf("%s envelope = %+v, want confirmation required", body, got)
			}
		}
		if env.pol.Paused() {
			t.Fatalf("policy became paused without confirmation")
		}
	})

	t.Run("bad content type and invalid JSON", func(t *testing.T) {
		rec := env.postAction(t, `{"action":"pause","confirm":true}`, "text/plain")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("text/plain status = %d, want 400", rec.Code)
		}
		rec = env.postAction(t, `{"action":"pause","confirm":true}`, "")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("missing content-type status = %d, want 400", rec.Code)
		}
		rec = env.postAction(t, `{"action":`, "application/json; charset=utf-8")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("invalid JSON status = %d, want 400", rec.Code)
		}
		assertJSONHeaders(t, rec)
		if got := decodeEnvelope(t, rec); got.OK || got.Error == "" {
			t.Errorf("invalid JSON envelope = %+v, want error", got)
		}
	})

	t.Run("body limit", func(t *testing.T) {
		body := `{"action":"log.clear","confirm":true,"pad":"` + strings.Repeat("a", 64<<10) + `"}`
		rec := env.postAction(t, body, "application/json")
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversize status = %d, want 413", rec.Code)
		}
		assertJSONHeaders(t, rec)
		if got := decodeEnvelope(t, rec); got.OK || got.Error == "" {
			t.Errorf("oversize envelope = %+v, want error", got)
		}
	})

	t.Run("unknown action", func(t *testing.T) {
		rec := env.postAction(t, `{"action":"nuke","confirm":true}`, "application/json")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		got := decodeEnvelope(t, rec)
		if got.OK || got.Error == "" {
			t.Errorf("envelope = %+v, want error", got)
		}
	})

	t.Run("pause and resume", func(t *testing.T) {
		rec := env.postAction(t, `{"action":"pause","confirm":true}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("pause status = %d, want 200", rec.Code)
		}
		assertJSONHeaders(t, rec)
		state := decodeState(t, decodeEnvelope(t, rec))
		if !state.Paused {
			t.Errorf("pause result paused = false, want true")
		}
		if !env.pol.Paused() {
			t.Errorf("policy.Paused() = false after pause action")
		}
		// GET /api/rules must reflect the pause.
		rulesRec := env.request(http.MethodGet, "/api/rules", nil)
		state = decodeState(t, decodeEnvelope(t, rulesRec))
		if !state.Paused {
			t.Errorf("GET /api/rules paused = false, want true")
		}

		rec = env.postAction(t, `{"action":"resume","confirm":true}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("resume status = %d, want 200", rec.Code)
		}
		state = decodeState(t, decodeEnvelope(t, rec))
		if state.Paused {
			t.Errorf("resume result paused = true, want false")
		}
		if env.pol.Paused() {
			t.Errorf("policy.Paused() = true after resume action")
		}
	})

	t.Run("rules add validation error", func(t *testing.T) {
		rec := env.postAction(t, `{"action":"rules.add","confirm":true,"pattern":"*"}`, "application/json")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
		got := decodeEnvelope(t, rec)
		if got.OK || !strings.HasPrefix(got.Error, "policy:") {
			t.Errorf("envelope = %+v, want policy error", got)
		}
		rulesRec := env.request(http.MethodGet, "/api/rules", nil)
		if state := decodeState(t, decodeEnvelope(t, rulesRec)); len(state.BlockedHosts) != 0 {
			t.Errorf("blocked_hosts = %v after rejected pattern, want empty", state.BlockedHosts)
		}
	})

	t.Run("rules add and remove", func(t *testing.T) {
		rec := env.postAction(t, `{"action":"rules.add","confirm":true,"pattern":"ads.example"}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("add status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		state := decodeState(t, decodeEnvelope(t, rec))
		if len(state.BlockedHosts) != 1 || state.BlockedHosts[0] != "ads.example" {
			t.Fatalf("after add blocked_hosts = %v, want [ads.example]", state.BlockedHosts)
		}
		rulesRec := env.request(http.MethodGet, "/api/rules", nil)
		state = decodeState(t, decodeEnvelope(t, rulesRec))
		if len(state.BlockedHosts) != 1 || state.BlockedHosts[0] != "ads.example" {
			t.Fatalf("GET rules after add = %v, want [ads.example]", state.BlockedHosts)
		}

		rec = env.postAction(t, `{"action":"rules.add","confirm":true,"pattern":"ads.example"}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("duplicate add status = %d, want 200", rec.Code)
		}
		if state = decodeState(t, decodeEnvelope(t, rec)); len(state.BlockedHosts) != 1 {
			t.Errorf("duplicate add blocked_hosts = %v, want one entry", state.BlockedHosts)
		}

		rec = env.postAction(t, `{"action":"rules.remove","confirm":true,"pattern":"ads.example"}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("remove status = %d, want 200", rec.Code)
		}
		state = decodeState(t, decodeEnvelope(t, rec))
		if len(state.BlockedHosts) != 0 {
			t.Errorf("after remove blocked_hosts = %v, want empty", state.BlockedHosts)
		}
	})

	t.Run("settings ua", func(t *testing.T) {
		rec := env.postAction(t, `{"action":"settings.ua","confirm":true,"user_agent":"GroxyUA/1.0"}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("ua status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		state := decodeState(t, decodeEnvelope(t, rec))
		if state.UserAgent != "GroxyUA/1.0" {
			t.Errorf("user_agent = %q, want GroxyUA/1.0", state.UserAgent)
		}
		rulesRec := env.request(http.MethodGet, "/api/rules", nil)
		if state = decodeState(t, decodeEnvelope(t, rulesRec)); state.UserAgent != "GroxyUA/1.0" {
			t.Errorf("GET rules user_agent = %q, want GroxyUA/1.0", state.UserAgent)
		}

		rec = env.postAction(t, `{"action":"settings.ua","confirm":true,"user_agent":""}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("clear ua status = %d, want 200", rec.Code)
		}
		if state = decodeState(t, decodeEnvelope(t, rec)); state.UserAgent != "" {
			t.Errorf("after clear user_agent = %q, want empty", state.UserAgent)
		}

		rec = env.postAction(t, "{\"action\":\"settings.ua\",\"confirm\":true,\"user_agent\":\"bad\\nua\"}", "application/json")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid ua status = %d, want 400", rec.Code)
		}
		got := decodeEnvelope(t, rec)
		if got.OK || !strings.HasPrefix(got.Error, "policy:") {
			t.Errorf("invalid ua envelope = %+v, want policy error", got)
		}
	})

	t.Run("log clear", func(t *testing.T) {
		env.tel.Record(telemetry.Event{Kind: "http", Method: http.MethodGet, Host: "one.example", Path: "/1", Status: 200})
		env.tel.Record(telemetry.Event{Kind: "http", Method: http.MethodGet, Host: "two.example", Path: "/2", Status: 200})
		rec := env.postAction(t, `{"action":"log.clear","confirm":true}`, "application/json")
		if rec.Code != http.StatusOK {
			t.Fatalf("log.clear status = %d, want 200", rec.Code)
		}
		assertJSONHeaders(t, rec)
		envl := decodeEnvelope(t, rec)
		if !envl.OK {
			t.Fatalf("log.clear envelope ok = false")
		}
		var result struct {
			Cleared int `json:"cleared"`
		}
		if err := json.Unmarshal(envl.Result, &result); err != nil {
			t.Fatalf("decode log.clear result: %v", err)
		}
		if result.Cleared != 2 {
			t.Errorf("cleared = %d, want 2", result.Cleared)
		}
		if n := len(env.tel.Requests(telemetry.Filter{})); n != 0 {
			t.Errorf("events after clear = %d, want 0", n)
		}
		if total := env.tel.Snapshot().RequestsTotal; total != 2 {
			t.Errorf("requests_total after clear = %d, want counters untouched at 2", total)
		}
	})
}

func TestMethodAndNotFound(t *testing.T) {
	env := newTestEnv(t)
	jsonCases := []struct {
		method string
		path   string
		token  bool
		want   int
	}{
		{method: http.MethodPost, path: "/api/stats", token: true, want: http.StatusMethodNotAllowed},
		{method: http.MethodPut, path: "/api/session", token: false, want: http.StatusMethodNotAllowed},
		{method: http.MethodGet, path: "/api/action", token: true, want: http.StatusMethodNotAllowed},
		{method: http.MethodGet, path: "/api/unknown", token: true, want: http.StatusNotFound},
		{method: http.MethodGet, path: "/api/unknown", token: false, want: http.StatusUnauthorized},
		{method: http.MethodGet, path: "/api", token: true, want: http.StatusNotFound},
	}
	for _, tc := range jsonCases {
		req := httptest.NewRequest(tc.method, "http://"+dashTestListen+tc.path, nil)
		if tc.token {
			req.Header.Set("X-Groxy-Token", env.token)
		}
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		assertJSONHeaders(t, rec)
		got := decodeEnvelope(t, rec)
		if got.OK || got.Error == "" {
			t.Errorf("%s %s envelope = %+v, want error", tc.method, tc.path, got)
		}
	}

	rec := env.requestNoToken(http.MethodGet, "/does-not-exist", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /does-not-exist status = %d, want 404", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Errorf("GET /does-not-exist Content-Type = %q, want text/plain", ct)
	}
	rec = env.requestNoToken(http.MethodPost, "/", nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST / status = %d, want 405", rec.Code)
	}
}

func TestAPIJSONNoStoreAndNoCORS(t *testing.T) {
	env := newTestEnv(t)
	cases := []struct {
		method      string
		path        string
		body        string
		contentType string
		token       bool
		want        int
	}{
		{method: http.MethodGet, path: "/api/session", token: false, want: http.StatusOK},
		{method: http.MethodGet, path: "/api/stats", token: true, want: http.StatusOK},
		{method: http.MethodGet, path: "/api/requests", token: true, want: http.StatusOK},
		{method: http.MethodGet, path: "/api/tunnels", token: true, want: http.StatusOK},
		{method: http.MethodGet, path: "/api/rules", token: true, want: http.StatusOK},
		{method: http.MethodPost, path: "/api/action", body: `{"action":"log.clear","confirm":true}`, contentType: "application/json", token: true, want: http.StatusOK},
		{method: http.MethodGet, path: "/api/unknown", token: true, want: http.StatusNotFound},
		{method: http.MethodGet, path: "/api/stats", token: false, want: http.StatusUnauthorized},
		{method: http.MethodPost, path: "/api/stats", token: true, want: http.StatusMethodNotAllowed},
	}
	for _, tc := range cases {
		var body io.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		req := httptest.NewRequest(tc.method, "http://"+dashTestListen+tc.path, body)
		if tc.token {
			req.Header.Set("X-Groxy-Token", env.token)
		}
		if tc.contentType != "" {
			req.Header.Set("Content-Type", tc.contentType)
		}
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s status = %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
		assertJSONHeaders(t, rec)
	}
}

func TestSSEStream(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	tel := telemetry.New(100)
	pol, err := policy.New("")
	if err != nil {
		ln.Close()
		t.Fatalf("policy.New: %v", err)
	}
	s, err := New(Config{
		Listen:    addr,
		Logger:    logger.New(io.Discard, logger.LevelError),
		Telemetry: tel,
		Policy:    pol,
		Mode:      "forward",
		ProxyAddr: "127.0.0.1:8080",
		Version:   "test",
	})
	if err != nil {
		ln.Close()
		t.Fatalf("dashboard.New: %v", err)
	}
	hs := httptest.NewUnstartedServer(s.Handler())
	hs.Listener = ln
	hs.Start()
	t.Cleanup(hs.Close)

	client := &http.Client{Timeout: 10 * time.Second}
	sessionResp, err := client.Get(hs.URL + "/api/session")
	if err != nil {
		t.Fatalf("GET session: %v", err)
	}
	sessionBody, err := io.ReadAll(sessionResp.Body)
	sessionResp.Body.Close()
	if err != nil {
		t.Fatalf("read session: %v", err)
	}
	var envl apiEnvelope
	if err := json.Unmarshal(sessionBody, &envl); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	var sess struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(envl.Result, &sess); err != nil || !isHexToken(sess.Token) {
		t.Fatalf("decode session token: %v (token=%q)", err, sess.Token)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hs.URL+"/api/stream", nil)
	if err != nil {
		t.Fatalf("new stream request: %v", err)
	}
	req.Header.Set("X-Groxy-Token", sess.Token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /api/stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("stream Content-Type = %q, want text/event-stream", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("stream Cache-Control = %q, want no-store", got)
	}
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Errorf("stream X-Accel-Buffering = %q, want no", got)
	}
	if got := resp.Header.Get("Connection"); !strings.EqualFold(got, "keep-alive") {
		t.Errorf("stream Connection = %q, want keep-alive", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("stream X-Content-Type-Options = %q, want nosniff", got)
	}

	tel.Record(telemetry.Event{
		Kind:     "http",
		Method:   http.MethodGet,
		Host:     "sse.example",
		Path:     "/sse/path",
		Status:   200,
		BytesIn:  5,
		BytesOut: 6,
	})

	br := bufio.NewReader(resp.Body)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read event line: %v", err)
	}
	if strings.TrimRight(line, "\r\n") != "event: request" {
		t.Fatalf("first line = %q, want event: request", line)
	}
	line, err = br.ReadString('\n')
	if err != nil {
		t.Fatalf("read data line: %v", err)
	}
	if !strings.HasPrefix(line, "data: ") {
		t.Fatalf("second line = %q, want data: prefix", line)
	}
	var ev telemetry.Event
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data: "))), &ev); err != nil {
		t.Fatalf("decode event data: %v", err)
	}
	if ev.ID == 0 || ev.Kind != "http" || ev.Method != http.MethodGet ||
		ev.Host != "sse.example" || ev.Path != "/sse/path" || ev.Status != 200 {
		t.Errorf("stream event = %+v, want recorded sse event", ev)
	}
	line, err = br.ReadString('\n')
	if err != nil {
		t.Fatalf("read frame terminator: %v", err)
	}
	if line != "\n" && line != "\r\n" {
		t.Errorf("frame terminator = %q, want blank line", line)
	}

	cancel()
	_ = resp.Body.Close()
}

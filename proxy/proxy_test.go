package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"Groxy/auth"
	"Groxy/logger"
)

// startProxy starts a proxy on a fresh loopback listener and registers its
// ListenAddr so the self-loop guard is active.
func startProxy(t *testing.T, mutate func(*Config)) (*Proxy, *httptest.Server, *url.URL) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg := Config{
		Logger:     logger.New(io.Discard, logger.LevelError),
		ListenAddr: ln.Addr().String(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		ln.Close()
		t.Fatalf("New: %v", err)
	}
	srv := httptest.NewUnstartedServer(p.Handler())
	srv.Listener = ln
	srv.Start()
	t.Cleanup(func() {
		srv.Close()
		p.Close()
	})
	proxyURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse proxy URL %q: %v", srv.URL, err)
	}
	return p, srv, proxyURL
}

func proxyClient(t *testing.T, proxyURL *url.URL) *http.Client {
	t.Helper()
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}

func plainClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}
}

func TestForwardPathAndQueryNotDoubled(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%s|%s", r.URL.RequestURI(), r.URL.RawQuery, r.Host)
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}

	_, _, proxyURL := startProxy(t, nil)
	resp, err := proxyClient(t, proxyURL).Get(upstream.URL + "/foo/bar?x=1")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %q", resp.StatusCode, body)
	}
	want := "/foo/bar?x=1|x=1|" + upstreamURL.Host
	if string(body) != want {
		t.Fatalf("upstream saw %q, want %q", body, want)
	}
}

func TestForwardPostBody(t *testing.T) {
	const payload = "hello from the post body"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read error", http.StatusInternalServerError)
			return
		}
		w.Write(body)
	}))
	defer upstream.Close()

	_, _, proxyURL := startProxy(t, nil)
	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/post", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "text/plain")
	resp, err := proxyClient(t, proxyURL).Do(req)
	if err != nil {
		t.Fatalf("POST via proxy: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(body) != payload {
		t.Fatalf("upstream echoed %q, want %q", body, payload)
	}
}

func TestForwardNoXForwardedFor(t *testing.T) {
	type captured struct {
		xffValues []string
		host      string
	}
	got := make(chan captured, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- captured{
			xffValues: r.Header.Values("X-Forwarded-For"),
			host:      r.Host,
		}
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream URL: %v", err)
	}

	_, _, proxyURL := startProxy(t, nil)
	resp, err := proxyClient(t, proxyURL).Get(upstream.URL + "/xff")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	c := <-got
	if len(c.xffValues) != 0 {
		t.Errorf("upstream saw X-Forwarded-For %q, want none", c.xffValues)
	}
	if c.host != upstreamURL.Host {
		t.Errorf("upstream saw Host %q, want %q", c.host, upstreamURL.Host)
	}
}

func TestForwardRejectsNonProxyRequest(t *testing.T) {
	_, srv, _ := startProxy(t, nil)
	resp, err := plainClient(t).Get(srv.URL)
	if err != nil {
		t.Fatalf("GET proxy URL: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestForwardAuth(t *testing.T) {
	authenticator, err := auth.New(auth.Config{Method: "token", Tokens: []string{"secret"}})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	_, _, proxyURL := startProxy(t, func(cfg *Config) { cfg.Auth = authenticator })
	client := proxyClient(t, proxyURL)

	// Missing credentials -> 407, upstream never called.
	resp, err := client.Get(upstream.URL + "/auth")
	if err != nil {
		t.Fatalf("GET without credentials: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("status without credentials = %d, want 407", resp.StatusCode)
	}
	if got := resp.Header.Get("Proxy-Authenticate"); got != `Basic realm="groxy"` {
		t.Errorf("Proxy-Authenticate = %q, want %q", got, `Basic realm="groxy"`)
	}
	if n := upstreamCalls.Load(); n != 0 {
		t.Errorf("upstream called %d times without credentials, want 0", n)
	}

	// Valid bearer token -> 200.
	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/auth", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Proxy-Authorization", "Bearer secret")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("GET with credentials: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status with credentials = %d, want 200", resp.StatusCode)
	}
	if string(body) != "ok" {
		t.Errorf("body = %q, want %q", body, "ok")
	}
	if n := upstreamCalls.Load(); n != 1 {
		t.Errorf("upstream called %d times with credentials, want 1", n)
	}
}

func TestCustomHeader(t *testing.T) {
	newUpstream := func(t *testing.T) (*httptest.Server, <-chan string) {
		t.Helper()
		headers := make(chan string, 1)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			headers <- r.Header.Get("X-Test")
			io.WriteString(w, "ok")
		}))
		t.Cleanup(upstream.Close)
		return upstream, headers
	}

	t.Run("forward", func(t *testing.T) {
		upstream, headers := newUpstream(t)
		_, _, proxyURL := startProxy(t, func(cfg *Config) {
			cfg.CustomHeader = "X-Test: hello"
		})
		resp, err := proxyClient(t, proxyURL).Get(upstream.URL + "/header")
		if err != nil {
			t.Fatalf("GET via proxy: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if got := <-headers; got != "hello" {
			t.Errorf("upstream saw X-Test %q, want %q", got, "hello")
		}
	})

	t.Run("reverse", func(t *testing.T) {
		upstream, headers := newUpstream(t)
		target, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatalf("parse target URL: %v", err)
		}
		_, srv, _ := startProxy(t, func(cfg *Config) {
			cfg.Target = target
			cfg.CustomHeader = "X-Test: hello"
		})
		resp, err := plainClient(t).Get(srv.URL + "/header")
		if err != nil {
			t.Fatalf("GET reverse proxy: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if got := <-headers; got != "hello" {
			t.Errorf("upstream saw X-Test %q, want %q", got, "hello")
		}
	})
}

func TestReverseProxy(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.URL.RequestURI())
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse target URL: %v", err)
	}

	_, srv, _ := startProxy(t, func(cfg *Config) { cfg.Target = target })
	resp, err := plainClient(t).Get(srv.URL + "/a/b?q=1")
	if err != nil {
		t.Fatalf("GET reverse proxy: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(body) != "/a/b?q=1" {
		t.Fatalf("upstream saw %q, want %q", body, "/a/b?q=1")
	}
}

func TestSelfLoopRejected(t *testing.T) {
	_, srv, proxyURL := startProxy(t, nil)
	resp, err := proxyClient(t, proxyURL).Get(srv.URL + "/loop")
	if err != nil {
		t.Fatalf("GET self via proxy: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestNewValidation(t *testing.T) {
	lg := logger.New(io.Discard, logger.LevelError)
	tests := []struct {
		name string
		cfg  Config
	}{
		{name: "nil logger", cfg: Config{}},
		{name: "bad target scheme", cfg: Config{Logger: lg, Target: &url.URL{Scheme: "ftp", Host: "example.com"}}},
		{name: "missing target host", cfg: Config{Logger: lg, Target: &url.URL{Scheme: "http"}}},
		{name: "custom header without colon", cfg: Config{Logger: lg, CustomHeader: "X-Test"}},
		{name: "custom header empty name", cfg: Config{Logger: lg, CustomHeader: ": value"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil {
				t.Fatalf("New succeeded, want error")
			}
		})
	}

	t.Run("default timeout and transport", func(t *testing.T) {
		p, err := New(Config{Logger: lg})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer p.Close()
		if p.transport.ResponseHeaderTimeout != 30*time.Second {
			t.Errorf("ResponseHeaderTimeout = %v, want 30s", p.transport.ResponseHeaderTimeout)
		}
		if p.transport.Proxy != nil {
			t.Errorf("transport.Proxy is set, want nil")
		}
		if p.transport.TLSClientConfig != nil && p.transport.TLSClientConfig.InsecureSkipVerify {
			t.Errorf("TLS InsecureSkipVerify is set, want default verification")
		}
	})
}

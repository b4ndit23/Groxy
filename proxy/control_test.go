package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"Groxy/auth"
	"Groxy/logger"
	"Groxy/policy"
	"Groxy/telemetry"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestForwardBlockedRule(t *testing.T) {
	pol, err := policy.New("")
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	if added, err := pol.AddBlock("127.0.0.1"); err != nil || !added {
		t.Fatalf("AddBlock: added=%v err=%v", added, err)
	}
	tel := telemetry.New(100)

	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, "should not be reached")
	}))
	defer upstream.Close()

	_, _, proxyURL := startProxy(t, func(cfg *Config) {
		cfg.Telemetry = tel
		cfg.Policy = pol
	})
	resp, err := proxyClient(t, proxyURL).Get(upstream.URL + "/blocked?token=secret")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %q", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "blocked by groxy rule") {
		t.Fatalf("body = %q, want blocked by groxy rule", body)
	}
	if got := calls.Load(); got != 0 {
		t.Fatalf("upstream called %d times, want 0", got)
	}

	var events []telemetry.Event
	waitFor(t, "blocked event", func() bool {
		events = tel.Requests(telemetry.Filter{})
		return len(events) == 1
	})
	ev := events[0]
	if !ev.Blocked || ev.Status != http.StatusForbidden || ev.Kind != "http" {
		t.Errorf("event = %+v, want blocked http 403", ev)
	}
	if ev.Host != "127.0.0.1" || ev.Path != "/blocked" {
		t.Errorf("event host/path = %q/%q, want 127.0.0.1//blocked", ev.Host, ev.Path)
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(tel.Requests(telemetry.Filter{})); n != 1 {
		t.Errorf("recorded %d events, want exactly 1", n)
	}
}

func TestConnectBlockedRule(t *testing.T) {
	pol, err := policy.New("")
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	if _, err := pol.AddBlock("127.0.0.1"); err != nil {
		t.Fatalf("AddBlock: %v", err)
	}
	tel := telemetry.New(100)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var accepts atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			conn.Close()
		}
	}()

	_, _, proxyURL := startProxy(t, func(cfg *Config) {
		cfg.Telemetry = tel
		cfg.Policy = pol
	})
	target := ln.Addr().String()
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	statusLine := readConnectResponse(t, bufio.NewReader(conn))
	conn.Close()
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("status line = %q, want 403", statusLine)
	}
	if n := accepts.Load(); n != 0 {
		t.Fatalf("blocked CONNECT reached backend %d times, want 0", n)
	}

	var events []telemetry.Event
	waitFor(t, "blocked connect event", func() bool {
		events = tel.Requests(telemetry.Filter{Kind: "connect"})
		return len(events) == 1
	})
	ev := events[0]
	if !ev.Blocked || ev.Status != http.StatusForbidden || ev.Method != http.MethodConnect {
		t.Errorf("event = %+v, want blocked CONNECT 403", ev)
	}
	if ev.Host != "127.0.0.1" || ev.Path != "" || ev.BytesIn != 0 || ev.BytesOut != 0 {
		t.Errorf("event host/path/bytes = %q/%q/%d/%d, want 127.0.0.1/\"\"/0/0", ev.Host, ev.Path, ev.BytesIn, ev.BytesOut)
	}
}

func TestPausedForwardConnectAndReverse(t *testing.T) {
	t.Run("forward", func(t *testing.T) {
		pol, err := policy.New("")
		if err != nil {
			t.Fatalf("policy.New: %v", err)
		}
		if err := pol.SetPaused(true); err != nil {
			t.Fatalf("SetPaused: %v", err)
		}
		tel := telemetry.New(100)

		var calls atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			io.WriteString(w, "ok")
		}))
		defer upstream.Close()

		_, _, proxyURL := startProxy(t, func(cfg *Config) {
			cfg.Telemetry = tel
			cfg.Policy = pol
		})
		client := proxyClient(t, proxyURL)
		resp, err := client.Get(upstream.URL + "/paused")
		if err != nil {
			t.Fatalf("GET via proxy: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
		if !strings.Contains(string(body), "groxy is paused") {
			t.Fatalf("body = %q, want groxy is paused", body)
		}
		if n := calls.Load(); n != 0 {
			t.Fatalf("upstream called %d times while paused, want 0", n)
		}

		var events []telemetry.Event
		waitFor(t, "paused forward event", func() bool {
			events = tel.Requests(telemetry.Filter{})
			return len(events) == 1
		})
		ev := events[0]
		if !ev.Blocked || ev.Status != http.StatusServiceUnavailable || ev.Kind != "http" {
			t.Errorf("event = %+v, want blocked http 503", ev)
		}
		if ev.Host != "127.0.0.1" || ev.Path != "/paused" {
			t.Errorf("event host/path = %q/%q, want 127.0.0.1//paused", ev.Host, ev.Path)
		}

		if err := pol.SetPaused(false); err != nil {
			t.Fatalf("resume: %v", err)
		}
		resp, err = client.Get(upstream.URL + "/resumed")
		if err != nil {
			t.Fatalf("GET after resume: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status after resume = %d, want 200", resp.StatusCode)
		}
		waitFor(t, "post-resume event", func() bool {
			return len(tel.Requests(telemetry.Filter{})) == 2
		})
		newest := tel.Requests(telemetry.Filter{})[0]
		if newest.Blocked || newest.Status != http.StatusOK || newest.Path != "/resumed" {
			t.Errorf("newest event = %+v, want unblocked 200 /resumed", newest)
		}
	})

	t.Run("connect", func(t *testing.T) {
		pol, err := policy.New("")
		if err != nil {
			t.Fatalf("policy.New: %v", err)
		}
		if err := pol.SetPaused(true); err != nil {
			t.Fatalf("SetPaused: %v", err)
		}
		tel := telemetry.New(100)
		echoAddr := startEchoServer(t)
		_, _, proxyURL := startProxy(t, func(cfg *Config) {
			cfg.Telemetry = tel
			cfg.Policy = pol
		})

		conn, err := net.Dial("tcp", proxyURL.Host)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
		statusLine := readConnectResponse(t, bufio.NewReader(conn))
		conn.Close()
		if !strings.Contains(statusLine, "503") {
			t.Fatalf("status line = %q, want 503", statusLine)
		}

		var events []telemetry.Event
		waitFor(t, "paused connect event", func() bool {
			events = tel.Requests(telemetry.Filter{Kind: "connect"})
			return len(events) == 1
		})
		ev := events[0]
		if !ev.Blocked || ev.Status != http.StatusServiceUnavailable || ev.Method != http.MethodConnect {
			t.Errorf("event = %+v, want blocked CONNECT 503", ev)
		}
		if ev.Host != "127.0.0.1" || ev.Path != "" {
			t.Errorf("event host/path = %q/%q, want 127.0.0.1/\"\"", ev.Host, ev.Path)
		}
	})

	t.Run("reverse", func(t *testing.T) {
		pol, err := policy.New("")
		if err != nil {
			t.Fatalf("policy.New: %v", err)
		}
		if err := pol.SetPaused(true); err != nil {
			t.Fatalf("SetPaused: %v", err)
		}
		tel := telemetry.New(100)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "ok")
		}))
		defer upstream.Close()
		target, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatalf("parse target: %v", err)
		}
		_, srv, _ := startProxy(t, func(cfg *Config) {
			cfg.Target = target
			cfg.Telemetry = tel
			cfg.Policy = pol
		})
		resp, err := plainClient(t).Get(srv.URL + "/reverse-paused")
		if err != nil {
			t.Fatalf("GET reverse proxy: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
		var events []telemetry.Event
		waitFor(t, "paused reverse event", func() bool {
			events = tel.Requests(telemetry.Filter{})
			return len(events) == 1
		})
		ev := events[0]
		if !ev.Blocked || ev.Status != http.StatusServiceUnavailable || ev.Path != "/reverse-paused" {
			t.Errorf("event = %+v, want blocked 503 /reverse-paused", ev)
		}
		if ev.Host != target.Hostname() {
			t.Errorf("event host = %q, want %q", ev.Host, target.Hostname())
		}
	})
}

func TestUAOverrideAndCustomHeader(t *testing.T) {
	type seen struct {
		ua    string
		xtest string
	}

	t.Run("forward", func(t *testing.T) {
		ch := make(chan seen, 3)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ch <- seen{ua: r.Header.Get("User-Agent"), xtest: r.Header.Get("X-Test")}
			io.WriteString(w, "ok")
		}))
		defer upstream.Close()
		pol, err := policy.New("")
		if err != nil {
			t.Fatalf("policy.New: %v", err)
		}
		_, _, proxyURL := startProxy(t, func(cfg *Config) {
			cfg.Policy = pol
			cfg.CustomHeader = "X-Test: hello"
		})
		client := proxyClient(t, proxyURL)
		send := func(ua string) {
			t.Helper()
			req, err := http.NewRequest(http.MethodGet, upstream.URL+"/ua", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("User-Agent", ua)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("GET via proxy: %v", err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
		}

		send("browser-ua/1.0")
		if got := <-ch; got.ua != "browser-ua/1.0" || got.xtest != "hello" {
			t.Errorf("without override: ua=%q xtest=%q, want browser-ua/1.0/hello", got.ua, got.xtest)
		}

		if err := pol.SetUserAgent("GroxyOverride/2.0"); err != nil {
			t.Fatalf("SetUserAgent: %v", err)
		}
		send("browser-ua/1.0")
		if got := <-ch; got.ua != "GroxyOverride/2.0" || got.xtest != "hello" {
			t.Errorf("with override: ua=%q xtest=%q, want GroxyOverride/2.0/hello", got.ua, got.xtest)
		}

		if err := pol.SetUserAgent(""); err != nil {
			t.Fatalf("clear user agent: %v", err)
		}
		send("browser-ua/3.0")
		if got := <-ch; got.ua != "browser-ua/3.0" || got.xtest != "hello" {
			t.Errorf("after clear: ua=%q xtest=%q, want browser-ua/3.0/hello", got.ua, got.xtest)
		}
	})

	t.Run("reverse", func(t *testing.T) {
		ch := make(chan seen, 2)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ch <- seen{ua: r.Header.Get("User-Agent"), xtest: r.Header.Get("X-Test")}
			io.WriteString(w, "ok")
		}))
		defer upstream.Close()
		target, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatalf("parse target: %v", err)
		}
		pol, err := policy.New("")
		if err != nil {
			t.Fatalf("policy.New: %v", err)
		}
		if err := pol.SetUserAgent("ReverseUA/1.0"); err != nil {
			t.Fatalf("SetUserAgent: %v", err)
		}
		_, srv, _ := startProxy(t, func(cfg *Config) {
			cfg.Target = target
			cfg.Policy = pol
			cfg.CustomHeader = "X-Test: hello"
		})
		send := func(ua string) {
			t.Helper()
			req, err := http.NewRequest(http.MethodGet, srv.URL+"/revua", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			req.Header.Set("User-Agent", ua)
			resp, err := plainClient(t).Do(req)
			if err != nil {
				t.Fatalf("GET reverse proxy: %v", err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
		}

		send("browser-ua/1.0")
		if got := <-ch; got.ua != "ReverseUA/1.0" || got.xtest != "hello" {
			t.Errorf("reverse with override: ua=%q xtest=%q, want ReverseUA/1.0/hello", got.ua, got.xtest)
		}
		if err := pol.SetUserAgent(""); err != nil {
			t.Fatalf("clear user agent: %v", err)
		}
		send("browser-ua/2.0")
		if got := <-ch; got.ua != "browser-ua/2.0" || got.xtest != "hello" {
			t.Errorf("reverse after clear: ua=%q xtest=%q, want browser-ua/2.0/hello", got.ua, got.xtest)
		}
	})
}

func TestForwardEventFields(t *testing.T) {
	t.Run("get strips query and host port", func(t *testing.T) {
		const responseBody = "response-body"
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, responseBody)
		}))
		defer upstream.Close()
		upstreamURL, err := url.Parse(upstream.URL)
		if err != nil {
			t.Fatalf("parse upstream URL: %v", err)
		}
		tel := telemetry.New(100)
		_, _, proxyURL := startProxy(t, func(cfg *Config) { cfg.Telemetry = tel })

		resp, err := proxyClient(t, proxyURL).Get(upstream.URL + "/secret/path?token=secret&x=1")
		if err != nil {
			t.Fatalf("GET via proxy: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != responseBody {
			t.Fatalf("status=%d body=%q, want 200 %q", resp.StatusCode, body, responseBody)
		}

		var events []telemetry.Event
		waitFor(t, "forward event", func() bool {
			events = tel.Requests(telemetry.Filter{})
			return len(events) == 1
		})
		ev := events[0]
		if ev.Kind != "http" || ev.Method != http.MethodGet {
			t.Errorf("kind/method = %q/%q, want http/GET", ev.Kind, ev.Method)
		}
		if ev.Host != upstreamURL.Hostname() {
			t.Errorf("host = %q, want %q", ev.Host, upstreamURL.Hostname())
		}
		if ev.Path != "/secret/path" {
			t.Errorf("path = %q, want /secret/path", ev.Path)
		}
		if strings.Contains(ev.Path, "?") || strings.Contains(ev.Path, "token=") || strings.Contains(ev.Path, "x=1") {
			t.Errorf("path %q leaked query string", ev.Path)
		}
		if ev.Status != http.StatusOK {
			t.Errorf("status = %d, want 200", ev.Status)
		}
		if ev.BytesIn != 0 {
			t.Errorf("bytes_in = %d, want 0", ev.BytesIn)
		}
		if ev.BytesOut != int64(len(responseBody)) {
			t.Errorf("bytes_out = %d, want %d", ev.BytesOut, len(responseBody))
		}
		if ev.DurationMs < 0 || ev.Time.IsZero() || ev.ID == 0 || ev.Blocked {
			t.Errorf("event metadata = %+v, want valid non-blocked event", ev)
		}
	})

	t.Run("post records bytes_in", func(t *testing.T) {
		const payload = "payload123"
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer upstream.Close()
		tel := telemetry.New(100)
		_, _, proxyURL := startProxy(t, func(cfg *Config) { cfg.Telemetry = tel })

		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/post", strings.NewReader(payload))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := proxyClient(t, proxyURL).Do(req)
		if err != nil {
			t.Fatalf("POST via proxy: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", resp.StatusCode)
		}

		var events []telemetry.Event
		waitFor(t, "post event", func() bool {
			events = tel.Requests(telemetry.Filter{})
			return len(events) == 1
		})
		ev := events[0]
		if ev.Method != http.MethodPost || ev.Status != http.StatusNoContent || ev.Path != "/post" {
			t.Errorf("event = %+v, want POST 204 /post", ev)
		}
		if ev.BytesIn != int64(len(payload)) {
			t.Errorf("bytes_in = %d, want %d", ev.BytesIn, len(payload))
		}
	})
}

func TestForwardFailureEventsRecordedOnce(t *testing.T) {
	tel := telemetry.New(100)
	_, srv, proxyURL := startProxy(t, func(cfg *Config) { cfg.Telemetry = tel })

	// Plain (non-proxy) request -> 400.
	resp, err := plainClient(t).Get(srv.URL)
	if err != nil {
		t.Fatalf("GET proxy URL: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("plain request status = %d, want 400", resp.StatusCode)
	}
	waitFor(t, "400 event", func() bool {
		return len(tel.Requests(telemetry.Filter{})) == 1
	})
	if ev := tel.Requests(telemetry.Filter{})[0]; ev.Status != http.StatusBadRequest || ev.Kind != "http" {
		t.Errorf("plain request event = %+v, want http 400", ev)
	}

	// Self-loop -> 400.
	resp, err = proxyClient(t, proxyURL).Get(srv.URL + "/loop")
	if err != nil {
		t.Fatalf("GET self via proxy: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("self-loop status = %d, want 400", resp.StatusCode)
	}
	waitFor(t, "self-loop event", func() bool {
		return len(tel.Requests(telemetry.Filter{})) == 2
	})
	if ev := tel.Requests(telemetry.Filter{})[0]; ev.Status != http.StatusBadRequest || ev.Path != "/loop" {
		t.Errorf("self-loop event = %+v, want 400 /loop", ev)
	}

	// Closed upstream port -> 502.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := ln.Addr().String()
	ln.Close()
	resp, err = proxyClient(t, proxyURL).Get("http://" + deadAddr + "/dead")
	if err != nil {
		t.Fatalf("GET dead upstream: %v", err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("dead upstream status = %d, want 502", resp.StatusCode)
	}
	waitFor(t, "502 event", func() bool {
		return len(tel.Requests(telemetry.Filter{})) == 3
	})
	ev := tel.Requests(telemetry.Filter{})[0]
	if ev.Status != http.StatusBadGateway || ev.Path != "/dead" || ev.Host != "127.0.0.1" {
		t.Errorf("502 event = %+v, want 502 /dead 127.0.0.1", ev)
	}
	if got := tel.Snapshot().ErrorsTotal; got != 1 {
		t.Errorf("errors_total = %d, want 1", got)
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(tel.Requests(telemetry.Filter{})); n != 3 {
		t.Errorf("recorded %d events, want exactly 3", n)
	}
}

func TestReverseEventAndBlockRulesIgnored(t *testing.T) {
	const responseBody = "reverse-body"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, responseBody)
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	pol, err := policy.New("")
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	if _, err := pol.AddBlock("127.0.0.1"); err != nil {
		t.Fatalf("AddBlock: %v", err)
	}
	tel := telemetry.New(100)

	_, srv, _ := startProxy(t, func(cfg *Config) {
		cfg.Target = target
		cfg.Telemetry = tel
		cfg.Policy = pol
	})
	resp, err := plainClient(t).Get(srv.URL + "/rev/path?token=secret")
	if err != nil {
		t.Fatalf("GET reverse proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != responseBody {
		t.Fatalf("status=%d body=%q, want 200 %q", resp.StatusCode, body, responseBody)
	}

	var events []telemetry.Event
	waitFor(t, "reverse event", func() bool {
		events = tel.Requests(telemetry.Filter{})
		return len(events) == 1
	})
	ev := events[0]
	if ev.Kind != "http" || ev.Method != http.MethodGet || ev.Path != "/rev/path" {
		t.Errorf("event = %+v, want http GET /rev/path", ev)
	}
	if ev.Host != target.Hostname() {
		t.Errorf("host = %q, want %q", ev.Host, target.Hostname())
	}
	if ev.Status != http.StatusOK || ev.BytesOut != int64(len(responseBody)) || ev.Blocked {
		t.Errorf("event stats = %+v, want 200 bytes_out=%d unblocked", ev, len(responseBody))
	}
	if strings.Contains(ev.Path, "?") || strings.Contains(ev.Path, "secret") {
		t.Errorf("path %q leaked query string", ev.Path)
	}
}

func TestConnectTunnelTLS(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secure-ok")
	}))
	defer tlsSrv.Close()
	tel := telemetry.New(100)
	_, _, proxyURL := startProxy(t, func(cfg *Config) { cfg.Telemetry = tel })

	tr := &http.Transport{
		Proxy:           http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test server certificate is self-signed
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Timeout: 10 * time.Second, Transport: tr}

	resp, err := client.Get(tlsSrv.URL + "/tls")
	if err != nil {
		t.Fatalf("GET via CONNECT tunnel: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()
	if resp.StatusCode != http.StatusOK || string(body) != "secure-ok" {
		t.Fatalf("status=%d body=%q, want 200 secure-ok", resp.StatusCode, body)
	}

	waitFor(t, "tunnel close and connect event", func() bool {
		connectEvents := tel.Requests(telemetry.Filter{Kind: "connect"})
		return len(tel.Tunnels()) == 0 && len(connectEvents) == 1
	})

	stats := tel.Snapshot()
	if stats.TunnelsTotal != 1 || stats.TunnelsActive != 0 {
		t.Errorf("tunnels total/active = %d/%d, want 1/0", stats.TunnelsTotal, stats.TunnelsActive)
	}
	events := tel.Requests(telemetry.Filter{Kind: "connect"})
	if len(events) != 1 {
		t.Fatalf("connect events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Kind != "connect" || ev.Method != http.MethodConnect || ev.Status != http.StatusOK {
		t.Errorf("event = %+v, want connect CONNECT 200", ev)
	}
	if ev.Host != "127.0.0.1" || ev.Path != "" {
		t.Errorf("event host/path = %q/%q, want 127.0.0.1/\"\"", ev.Host, ev.Path)
	}
	if ev.BytesIn <= 0 || ev.BytesOut <= 0 {
		t.Errorf("bytes_in/out = %d/%d, want both > 0", ev.BytesIn, ev.BytesOut)
	}
	if ev.DurationMs < 0 || ev.Time.IsZero() {
		t.Errorf("event timing = %+v, want duration >= 0 and time set", ev)
	}
	if n := len(tel.Requests(telemetry.Filter{})); n != 1 {
		t.Errorf("total recorded events = %d, want 1", n)
	}
}

func startBlockingBackend(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Read until EOF so the backend stays open without answering
				// and closes as soon as the proxy half-closes the connection.
				_, _ = io.Copy(io.Discard, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestConnectTunnelLiveAndClose(t *testing.T) {
	backendAddr := startBlockingBackend(t)
	backendHost, backendPort, err := net.SplitHostPort(backendAddr)
	if err != nil {
		t.Fatalf("split backend addr: %v", err)
	}
	tel := telemetry.New(100)
	_, _, proxyURL := startProxy(t, func(cfg *Config) { cfg.Telemetry = tel })

	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", backendAddr, backendAddr)
	br := bufio.NewReader(conn)
	statusLine := readConnectResponse(t, br)
	if !strings.Contains(statusLine, "200") {
		conn.Close()
		t.Fatalf("status line = %q, want 200", statusLine)
	}

	waitFor(t, "active tunnel view", func() bool {
		return len(tel.Tunnels()) == 1
	})
	views := tel.Tunnels()
	if len(views) != 1 {
		t.Fatalf("tunnels = %d, want 1", len(views))
	}
	if views[0].Host != backendHost || views[0].Port != backendPort {
		t.Errorf("tunnel host/port = %q/%q, want %q/%q", views[0].Host, views[0].Port, backendHost, backendPort)
	}
	if views[0].ID == 0 || views[0].StartedAt.IsZero() {
		t.Errorf("tunnel view = %+v, want id and start time", views[0])
	}
	// The traffic row is recorded when the tunnel opens, not when it closes,
	// so active browsing shows up in TRAFFIC while the tunnel is still live.
	waitFor(t, "live connect event while tunnel is open", func() bool {
		return len(tel.Requests(telemetry.Filter{Kind: "connect"})) == 1
	})
	liveEvents := tel.Requests(telemetry.Filter{Kind: "connect"})
	if len(liveEvents) != 1 {
		t.Fatalf("live connect events = %d, want 1", len(liveEvents))
	}
	liveEv := liveEvents[0]
	if liveEv.Status != http.StatusOK || liveEv.TunnelID != views[0].ID || liveEv.Host != backendHost {
		t.Errorf("live event = %+v, want open 200 row for %q linked to tunnel %d", liveEv, backendHost, views[0].ID)
	}
	stats := tel.Snapshot()
	if stats.TunnelsActive != 1 || stats.TunnelsTotal != 1 {
		t.Errorf("tunnels active/total = %d/%d, want 1/1", stats.TunnelsActive, stats.TunnelsTotal)
	}

	conn.Close()
	waitFor(t, "tunnel close", func() bool {
		return len(tel.Tunnels()) == 0 && len(tel.Requests(telemetry.Filter{Kind: "connect"})) == 1
	})
	events := tel.Requests(telemetry.Filter{Kind: "connect"})
	if len(events) != 1 {
		t.Fatalf("connect events = %d, want 1", len(events))
	}
	ev := events[0]
	if ev.Status != http.StatusOK || ev.Host != backendHost || ev.Path != "" {
		t.Errorf("event = %+v, want 200 host %q empty path", ev, backendHost)
	}
	if ev.ID != liveEv.ID {
		t.Errorf("closed event ID = %d, want live row %d updated in place", ev.ID, liveEv.ID)
	}
	if ev.BytesIn < 0 || ev.BytesOut < 0 {
		t.Errorf("bytes_in/out = %d/%d, want non-negative", ev.BytesIn, ev.BytesOut)
	}
	if stats := tel.Snapshot(); stats.TunnelsActive != 0 || stats.TunnelsTotal != 1 {
		t.Errorf("after close tunnels active/total = %d/%d, want 0/1", stats.TunnelsActive, stats.TunnelsTotal)
	}
}

func TestConnectFailureEvents(t *testing.T) {
	tel := telemetry.New(100)
	_, _, proxyURL := startProxy(t, func(cfg *Config) { cfg.Telemetry = tel })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	deadAddr := ln.Addr().String()
	ln.Close()

	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", deadAddr, deadAddr)
	statusLine := readConnectResponse(t, bufio.NewReader(conn))
	conn.Close()
	if !strings.Contains(statusLine, "502") {
		t.Fatalf("dial-fail status line = %q, want 502", statusLine)
	}
	waitFor(t, "connect 502 event", func() bool {
		return len(tel.Requests(telemetry.Filter{Kind: "connect"})) == 1
	})
	ev := tel.Requests(telemetry.Filter{Kind: "connect"})[0]
	if ev.Status != http.StatusBadGateway || ev.BytesIn != 0 || ev.BytesOut != 0 || ev.Blocked {
		t.Errorf("dial-fail event = %+v, want 502 with zero bytes, unblocked", ev)
	}

	conn, err = net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", proxyURL.Host, proxyURL.Host)
	statusLine = readConnectResponse(t, bufio.NewReader(conn))
	conn.Close()
	if !strings.Contains(statusLine, "400") {
		t.Fatalf("self-loop status line = %q, want 400", statusLine)
	}
	waitFor(t, "connect self-loop event", func() bool {
		return len(tel.Requests(telemetry.Filter{Kind: "connect"})) == 2
	})
	ev = tel.Requests(telemetry.Filter{Kind: "connect"})[0]
	if ev.Status != http.StatusBadRequest || ev.BytesIn != 0 || ev.BytesOut != 0 {
		t.Errorf("self-loop event = %+v, want 400 with zero bytes", ev)
	}
	if stats := tel.Snapshot(); stats.TunnelsTotal != 0 {
		t.Errorf("tunnels_total = %d, want 0 for failed tunnels", stats.TunnelsTotal)
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// Query strings often carry session tokens or reset codes; every log line
// (DEBUG request dump, INFO access log, WARN auth, ERROR proxy failure) must
// replace them with a marker instead of printing the values.
func TestLogsRedactQueryStrings(t *testing.T) {
	buf := &syncBuf{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()
	_, _, proxyURL := startProxy(t, func(cfg *Config) {
		cfg.Logger = logger.New(buf, logger.LevelDebug)
	})

	client := proxyClient(t, proxyURL)
	resp, err := client.Get(upstream.URL + "/page?token=ACCESS_SECRET")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	waitFor(t, "access log line", func() bool {
		return strings.Contains(buf.String(), "?[redacted]")
	})

	// 502 path: a closed port makes the shared transport fail.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dead := ln.Addr().String()
	ln.Close()
	badResp, err := client.Get("http://" + dead + "/fail?token=ERROR_SECRET")
	if err != nil {
		t.Fatalf("GET dead upstream via proxy: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", badResp.StatusCode)
	}
	waitFor(t, "proxy error log line", func() bool {
		return strings.Contains(buf.String(), "proxy error:")
	})

	out := buf.String()
	for _, secret := range []string{"ACCESS_SECRET", "ERROR_SECRET"} {
		if strings.Contains(out, secret) {
			t.Errorf("log leaked query secret %q:\n%s", secret, out)
		}
	}
	if got := strings.Count(out, "?[redacted]"); got < 3 {
		// DEBUG request line + INFO access log for both requests at least.
		t.Errorf("expected ?[redacted] markers in request/access/error lines, got %d:\n%s", got, out)
	}
}

func TestAuthWarnRedactsQueryString(t *testing.T) {
	buf := &syncBuf{}
	authn, err := auth.New(auth.Config{Method: "basic", Username: "u", Password: "p"})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	_, _, proxyURL := startProxy(t, func(cfg *Config) {
		cfg.Logger = logger.New(buf, logger.LevelDebug)
		cfg.Auth = authn
	})
	resp, err := proxyClient(t, proxyURL).Get("http://example.invalid/denied?token=AUTH_SECRET")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407", resp.StatusCode)
	}
	waitFor(t, "auth warn line", func() bool {
		return strings.Contains(buf.String(), "proxy authentication required")
	})
	out := buf.String()
	if strings.Contains(out, "AUTH_SECRET") {
		t.Errorf("auth warning leaked query secret:\n%s", out)
	}
	if !strings.Contains(out, "?[redacted]") {
		t.Errorf("auth warning missing redaction marker:\n%s", out)
	}
}

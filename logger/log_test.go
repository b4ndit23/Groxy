package logger

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
)

var lineRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2}) \[(DEBUG|INFO|WARN|ERROR)\] (.*)$`)

func TestParseLevel(t *testing.T) {
	valid := map[string]Level{
		"debug":   LevelDebug,
		"DEBUG":   LevelDebug,
		"Info":    LevelInfo,
		"info":    LevelInfo,
		"warn":    LevelWarn,
		"WARN":    LevelWarn,
		"warning": LevelWarn,
		"Warning": LevelWarn,
		"error":   LevelError,
		"ERROR":   LevelError,
		"eRrOr":   LevelError,
	}
	for input, want := range valid {
		t.Run("valid/"+input, func(t *testing.T) {
			got, err := ParseLevel(input)
			if err != nil {
				t.Fatalf("ParseLevel(%q) returned error: %v", input, err)
			}
			if got != want {
				t.Fatalf("ParseLevel(%q) = %d, want %d", input, got, want)
			}
		})
	}

	invalid := []string{"", "trace", "fatal", "verbose", "warnning", "infoo", "debug ", "0", "errors", "warn warn"}
	for _, input := range invalid {
		t.Run("invalid/"+input, func(t *testing.T) {
			if got, err := ParseLevel(input); err == nil {
				t.Fatalf("ParseLevel(%q) = %d, want error", input, got)
			}
		})
	}
}

func TestLevelFiltering(t *testing.T) {
	const (
		all   = true
		never = false
	)
	tests := []struct {
		name string
		min  Level
		want map[string]bool
	}{
		{"debug includes all", LevelDebug, map[string]bool{"DEBUG": all, "INFO": all, "WARN": all, "ERROR": all}},
		{"info drops debug", LevelInfo, map[string]bool{"DEBUG": never, "INFO": all, "WARN": all, "ERROR": all}},
		{"warn drops debug and info", LevelWarn, map[string]bool{"DEBUG": never, "INFO": never, "WARN": all, "ERROR": all}},
		{"error only error", LevelError, map[string]bool{"DEBUG": never, "INFO": never, "WARN": never, "ERROR": all}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := New(&buf, tc.min)
			l.Debugf("debug message")
			l.Infof("info message")
			l.Warnf("warn message")
			l.Errorf("error message")

			out := buf.String()
			for label, want := range tc.want {
				marker := "[" + label + "] "
				if got := strings.Contains(out, marker); got != want {
					t.Errorf("min=%d: level %s present = %v, want %v; output:\n%s", tc.min, label, got, want, out)
				}
			}
		})
	}
}

func TestDebugfProducesNothingAtInfo(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, LevelInfo).Debugf("must not appear %s", "anywhere")
	if buf.Len() != 0 {
		t.Fatalf("Debugf at LevelInfo wrote %q, want nothing", buf.String())
	}
}

func TestOnlyErrorfAtLevelError(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelError)
	l.Debugf("d")
	l.Infof("i")
	l.Warnf("w")
	l.Errorf("e %d", 7)

	want := "[ERROR] e 7\n"
	if out := buf.String(); !strings.HasSuffix(out, want) {
		t.Fatalf("output %q does not end with %q", out, want)
	}
	if lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n"); len(lines) != 1 {
		t.Fatalf("got %d lines, want 1: %q", len(lines), buf.String())
	}
}

func TestLineFormat(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelDebug)
	l.Infof("hello %s %d", "world", 42)

	out := buf.String()
	if !strings.HasSuffix(out, "\n") {
		t.Fatalf("output %q does not end with newline", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1: %q", len(lines), out)
	}
	m := lineRe.FindStringSubmatch(lines[0])
	if m == nil {
		t.Fatalf("line %q does not match RFC3339 + [LEVEL] format", lines[0])
	}
	if m[1] != "INFO" {
		t.Errorf("level tag = %q, want INFO", m[1])
	}
	if m[2] != "hello world 42" {
		t.Errorf("message = %q, want %q", m[2], "hello world 42")
	}
}

func TestRedactHeader(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  string
	}{
		{"Authorization", "Bearer secret", "[redacted]"},
		{"authorization", "Basic xyz", "[redacted]"},
		{"Proxy-Authorization", "Basic abc", "[redacted]"},
		{"PROXY-AUTHORIZATION", "Bearer tok", "[redacted]"},
		{"Cookie", "session=abc", "[redacted]"},
		{"cookie", "a=b", "[redacted]"},
		{"Set-Cookie", "session=abc; Path=/", "[redacted]"},
		{"SET-COOKIE", "a=b", "[redacted]"},
		{"User-Agent", "Groxy/1.0", "Groxy/1.0"},
		{"X-Custom", "value", "value"},
		{"", "plain", "plain"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactHeader(tc.name, tc.value); got != tc.want {
				t.Errorf("RedactHeader(%q, %q) = %q, want %q", tc.name, tc.value, got, tc.want)
			}
		})
	}
}

func assertSortedHeaderLines(t *testing.T, lines []string) {
	t.Helper()
	var names []string
	for _, line := range lines {
		if rest, ok := strings.CutPrefix(line, "header: "); ok {
			name, _, ok := strings.Cut(rest, ": ")
			if !ok {
				t.Fatalf("header line %q missing value separator", line)
			}
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		t.Fatalf("no header lines found")
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] >= names[i] {
			t.Errorf("header names not sorted (or duplicated): %v", names)
			return
		}
	}
}

func TestLogRequest(t *testing.T) {
	// Build the fake Basic credential at runtime so no credential-shaped
	// literal is committed (secret scanners flag static base64 blobs).
	basicCred := base64.StdEncoding.EncodeToString([]byte("test-user:test-pass"))
	r := httptest.NewRequest(http.MethodGet, "http://example.com/hello?x=1", nil)
	r.Header.Set("Authorization", "Bearer super-secret-token")
	r.Header.Set("Proxy-Authorization", "Basic "+basicCred)
	r.Header.Set("Cookie", "session=super-secret-cookie")
	r.Header.Set("User-Agent", "GroxyTest/1.0")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")

	var buf bytes.Buffer
	New(&buf, LevelDebug).LogRequest(r)
	out := buf.String()

	for _, want := range []string{
		"request: GET http://example.com/hello?[redacted]",
		"header: Authorization: [redacted]",
		"header: Proxy-Authorization: [redacted]",
		"header: Cookie: [redacted]",
		"header: User-Agent: GroxyTest/1.0",
		"header: X-Forwarded-For: 203.0.113.7",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q; output:\n%s", want, out)
		}
	}
	for _, secret := range []string{"super-secret-token", basicCred, "super-secret-cookie"} {
		if strings.Contains(out, secret) {
			t.Errorf("output leaked secret %q; output:\n%s", secret, out)
		}
	}

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("got %d lines, want 6 (request line + 5 headers):\n%s", len(lines), out)
	}
	var bodies []string
	for _, line := range lines {
		m := lineRe.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("line %q does not match log format", line)
		}
		if m[1] != "DEBUG" {
			t.Errorf("line level = %q, want DEBUG: %q", m[1], line)
		}
		bodies = append(bodies, m[2])
	}
	if bodies[0] != "request: GET http://example.com/hello?[redacted]" {
		t.Errorf("first line = %q, want request line", bodies[0])
	}
	if strings.Contains(out, "?x=1") || strings.Contains(out, "x=1") {
		t.Errorf("query string leaked into debug log:\n%s", out)
	}
	assertSortedHeaderLines(t, bodies[1:])
}

func TestLogRequestDroppedAtInfo(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://example.com/secret", nil)
	r.Header.Set("Authorization", "Bearer leaked-if-logged")

	var buf bytes.Buffer
	New(&buf, LevelInfo).LogRequest(r)
	if buf.Len() != 0 {
		t.Fatalf("LogRequest at LevelInfo wrote %q, want nothing", buf.String())
	}
}

func TestLogResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rec.Header().Add("Set-Cookie", "session=super-secret-cookie; Path=/; HttpOnly")
	rec.Header().Add("Set-Cookie", "theme=dark; Path=/")
	rec.Header().Set("X-Trace-Id", "trace-abc123")
	rec.WriteHeader(http.StatusOK)
	res := rec.Result()

	var buf bytes.Buffer
	New(&buf, LevelDebug).LogResponse(res)
	out := buf.String()

	for _, want := range []string{
		"response: 200 OK",
		"header: Set-Cookie: [redacted]",
		"header: Content-Type: text/plain; charset=utf-8",
		"header: X-Trace-Id: trace-abc123",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q; output:\n%s", want, out)
		}
	}
	for _, secret := range []string{"super-secret-cookie", "theme=dark"} {
		if strings.Contains(out, secret) {
			t.Errorf("output leaked cookie %q; output:\n%s", secret, out)
		}
	}

	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	var bodies []string
	for _, line := range lines {
		m := lineRe.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("line %q does not match log format", line)
		}
		if m[1] != "DEBUG" {
			t.Errorf("line level = %q, want DEBUG: %q", m[1], line)
		}
		bodies = append(bodies, m[2])
	}
	if bodies[0] != "response: 200 OK" {
		t.Errorf("first line = %q, want response line", bodies[0])
	}
	assertSortedHeaderLines(t, bodies[1:])
}

func TestLogResponseDroppedAtInfo(t *testing.T) {
	rec := httptest.NewRecorder()
	rec.Header().Set("Set-Cookie", "session=leaked-if-logged")
	rec.WriteHeader(http.StatusOK)

	var buf bytes.Buffer
	New(&buf, LevelInfo).LogResponse(rec.Result())
	if buf.Len() != 0 {
		t.Fatalf("LogResponse at LevelInfo wrote %q, want nothing", buf.String())
	}
}

func TestConcurrentLogging(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, LevelInfo)

	const goroutines = 8
	const perGoroutine = 25

	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < perGoroutine; j++ {
				l.Infof("worker %d message %d", id, j)
			}
		}(i)
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != goroutines*perGoroutine {
		t.Fatalf("got %d lines, want %d", len(lines), goroutines*perGoroutine)
	}
	for _, line := range lines {
		if !lineRe.MatchString(line) {
			t.Fatalf("malformed line: %q", line)
		}
		if n := strings.Count(line, "[INFO]"); n != 1 {
			t.Fatalf("line has %d level tags (interleaved writes): %q", n, line)
		}
	}
}

func TestRedactURL(t *testing.T) {
	cases := []struct {
		name string
		in   *url.URL
		want string
	}{
		{"nil", nil, ""},
		{"no query", mustParseURL(t, "http://example.com/a/b"), "http://example.com/a/b"},
		{"query", mustParseURL(t, "http://example.com/a/b?token=secret&x=1"), "http://example.com/a/b?[redacted]"},
		{"force query", mustParseURL(t, "http://example.com/a?"), "http://example.com/a?[redacted]"},
		{"path only with query", mustParseURL(t, "/a/b?session=abc"), "/a/b?[redacted]"},
		{"path only", mustParseURL(t, "/a/b"), "/a/b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactURL(tc.in)
			if got != tc.want {
				t.Fatalf("RedactURL = %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "secret") || strings.Contains(got, "session=abc") {
				t.Fatalf("RedactURL leaked query value: %q", got)
			}
		})
	}
}

func TestRedactQueryString(t *testing.T) {
	cases := map[string]string{
		"http://host/p?x=1": "http://host/p?[redacted]",
		"/p?x=1":            "/p?[redacted]",
		"host:443":          "host:443",
		"/p":                "/p",
		"/p?a=1?b=2":        "/p?[redacted]",
	}
	for in, want := range cases {
		if got := RedactQueryString(in); got != want {
			t.Errorf("RedactQueryString(%q) = %q, want %q", in, got, want)
		}
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	return u
}

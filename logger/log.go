package logger

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

var levelNames = [...]string{
	LevelDebug: "DEBUG",
	LevelInfo:  "INFO",
	LevelWarn:  "WARN",
	LevelError: "ERROR",
}

// ParseLevel accepts debug, info, warn, warning and error, case-insensitive.
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(s) {
	case "debug":
		return LevelDebug, nil
	case "info":
		return LevelInfo, nil
	case "warn", "warning":
		return LevelWarn, nil
	case "error":
		return LevelError, nil
	default:
		return 0, fmt.Errorf("unknown log level %q", s)
	}
}

type Logger struct {
	w   io.Writer
	min Level

	mu sync.Mutex
}

func New(w io.Writer, min Level) *Logger {
	if w == nil {
		w = io.Discard
	}
	return &Logger{w: w, min: min}
}

func (l *Logger) enabled(level Level) bool {
	return l != nil && level >= l.min
}

// write emits lines as complete log entries (timestamp + level prefix), holding
// the mutex for the whole batch so entries from concurrent callers never mix.
func (l *Logger) write(level Level, lines []string) {
	prefix := time.Now().Format(time.RFC3339) + " [" + levelNames[level] + "] "
	var b strings.Builder
	for _, line := range lines {
		b.WriteString(prefix)
		b.WriteString(line)
		b.WriteByte('\n')
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = io.WriteString(l.w, b.String())
}

func (l *Logger) logf(level Level, format string, args ...any) {
	if !l.enabled(level) {
		return
	}
	l.write(level, []string{fmt.Sprintf(format, args...)})
}

func (l *Logger) Debugf(format string, args ...any) { l.logf(LevelDebug, format, args...) }
func (l *Logger) Infof(format string, args ...any)  { l.logf(LevelInfo, format, args...) }
func (l *Logger) Warnf(format string, args ...any)  { l.logf(LevelWarn, format, args...) }
func (l *Logger) Errorf(format string, args ...any) { l.logf(LevelError, format, args...) }

// RedactHeader returns "[redacted]" for Authorization, Proxy-Authorization,
// Cookie and Set-Cookie (case-insensitive); otherwise value.
func RedactHeader(name, value string) string {
	switch strings.ToLower(name) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie":
		return "[redacted]"
	}
	return value
}

// headerLines renders one "header: NAME: VALUE" line per header name, sorted.
func headerLines(h http.Header) []string {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)

	lines := make([]string, 0, len(names))
	for _, name := range names {
		value := RedactHeader(name, strings.Join(h[name], ", "))
		lines = append(lines, "header: "+name+": "+value)
	}
	return lines
}

// RedactURL renders u without its query string, replacing a present query with
// a "?[redacted]" marker. Query values routinely carry session tokens, reset
// codes and magic-link secrets, so they never belong in a log line.
func RedactURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := *u
	if c.RawQuery != "" || c.ForceQuery {
		c.RawQuery = ""
		c.ForceQuery = false
		return c.String() + "?[redacted]"
	}
	return c.String()
}

// RedactQueryString removes the query part from a raw request target
// (e.g. "http://host/path?x=1" or "/path?x=1"), leaving a "?[redacted]" marker.
func RedactQueryString(target string) string {
	i := strings.IndexByte(target, '?')
	if i < 0 {
		return target
	}
	return target[:i] + "?[redacted]"
}

// LogRequest logs at DEBUG: request line + headers, sensitive values redacted, sorted names.
func (l *Logger) LogRequest(r *http.Request) {
	if !l.enabled(LevelDebug) || r == nil {
		return
	}
	url := ""
	if r.URL != nil {
		url = RedactURL(r.URL)
	}
	lines := make([]string, 0, 1+len(r.Header))
	lines = append(lines, "request: "+r.Method+" "+url)
	lines = append(lines, headerLines(r.Header)...)
	l.write(LevelDebug, lines)
}

// LogResponse logs at DEBUG: status + headers, sensitive values redacted, sorted names.
func (l *Logger) LogResponse(res *http.Response) {
	if !l.enabled(LevelDebug) || res == nil {
		return
	}
	status := res.Status
	if status == "" {
		status = strconv.Itoa(res.StatusCode)
	}
	lines := make([]string, 0, 1+len(res.Header))
	lines = append(lines, "response: "+status)
	lines = append(lines, headerLines(res.Header)...)
	l.write(LevelDebug, lines)
}

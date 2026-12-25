package proxy

import (
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"Groxy/logger"
	"Groxy/telemetry"
)

func defaultPortForScheme(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

// serveForward handles an HTTP forward-proxy request (absolute-URI form).
func (p *Proxy) serveForward(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	dest := ""
	path := ""
	if r.URL != nil {
		dest = logger.RedactURL(r.URL)
		path = r.URL.Path
	}
	ev := telemetry.Event{
		Kind:   "http",
		Method: r.Method,
		Path:   path,
	}
	host := ""
	if r.URL != nil && r.URL.Host != "" {
		host = eventHost(r.URL.Host)
	}
	blocked := false
	defer func() {
		ev.Host = host
		ev.Status = sw.statusCode()
		ev.BytesOut = sw.bytesWritten()
		if r.ContentLength > 0 {
			ev.BytesIn = r.ContentLength
		}
		ev.Blocked = blocked
		ev.DurationMs = time.Since(start).Milliseconds()
		p.record(ev)
		p.logCompleted(r, dest, sw.statusCode(), start)
	}()

	if r.URL == nil || r.URL.Host == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(sw, "bad request: forward proxy requires an absolute http(s) URL", http.StatusBadRequest)
		return
	}
	parsedHost, port, ok := splitHostPortDefault(r.URL.Host, defaultPortForScheme(r.URL.Scheme))
	if !ok {
		http.Error(sw, "bad request: invalid destination host", http.StatusBadRequest)
		return
	}
	host = eventHost(parsedHost)
	if p.cfg.Policy.Blocked(host) {
		blocked = true
		http.Error(sw, "blocked by groxy rule", http.StatusForbidden)
		return
	}
	if p.isSelfForwardTarget(parsedHost, port) {
		http.Error(sw, "refusing to proxy to myself", http.StatusBadRequest)
		return
	}

	p.cfg.Logger.LogRequest(r)

	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = pr.In.URL.Scheme
			pr.Out.URL.Host = pr.In.URL.Host
			pr.Out.Host = pr.In.Host
			pr.Out.Header.Del("X-Forwarded-For")
			if p.headerName != "" {
				pr.Out.Header.Set(p.headerName, p.headerValue)
			}
			if ua := p.cfg.Policy.UserAgent(); ua != "" {
				pr.Out.Header.Set("User-Agent", ua)
			}
		},
		Transport:    p.transport,
		ErrorHandler: p.errorHandler,
		ErrorLog:     p.errorLog,
	}
	rp.ServeHTTP(sw, r)
}

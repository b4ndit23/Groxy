package proxy

import (
	"net/http"
	"net/http/httputil"
	"time"

	"Groxy/logger"
	"Groxy/telemetry"
)

// serveReverse handles a request in reverse-proxy mode, targeting cfg.Target.
func (p *Proxy) serveReverse(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	p.cfg.Logger.LogRequest(r)
	path := ""
	if r.URL != nil {
		path = r.URL.Path
	}
	ev := telemetry.Event{
		Kind:   "http",
		Method: r.Method,
		Host:   eventHost(p.cfg.Target.Host),
		Path:   path,
	}
	if r.ContentLength > 0 {
		ev.BytesIn = r.ContentLength
	}
	defer func() {
		ev.Status = sw.statusCode()
		ev.BytesOut = sw.bytesWritten()
		ev.DurationMs = time.Since(start).Milliseconds()
		p.record(ev)
		p.logCompleted(r, logger.RedactURL(r.URL), sw.statusCode(), start)
	}()

	rp := httputil.NewSingleHostReverseProxy(p.cfg.Target)
	rp.Transport = p.transport
	rp.ErrorHandler = p.errorHandler
	rp.ErrorLog = p.errorLog

	director := rp.Director
	rp.Director = func(out *http.Request) {
		director(out)
		if p.headerName != "" {
			out.Header.Set(p.headerName, p.headerValue)
		}
		if ua := p.cfg.Policy.UserAgent(); ua != "" {
			out.Header.Set("User-Agent", ua)
		}
	}
	rp.ServeHTTP(sw, r)
}

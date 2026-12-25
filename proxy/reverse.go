package proxy

import (
	"net/http"
	"net/http/httputil"
	"time"
)

// serveReverse handles a request in reverse-proxy mode, targeting cfg.Target.
func (p *Proxy) serveReverse(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w}
	p.cfg.Logger.LogRequest(r)
	defer func() {
		p.logCompleted(r, r.URL.RequestURI(), sw.statusCode(), start)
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
	}
	rp.ServeHTTP(sw, r)
}

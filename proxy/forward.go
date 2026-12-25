package proxy

import (
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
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
	if r.URL != nil {
		dest = r.URL.String()
	}
	defer func() {
		p.logCompleted(r, dest, sw.statusCode(), start)
	}()

	if r.URL == nil || r.URL.Host == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") {
		http.Error(sw, "bad request: forward proxy requires an absolute http(s) URL", http.StatusBadRequest)
		return
	}
	host, port, ok := splitHostPortDefault(r.URL.Host, defaultPortForScheme(r.URL.Scheme))
	if !ok {
		http.Error(sw, "bad request: invalid destination host", http.StatusBadRequest)
		return
	}
	if p.isSelfForwardTarget(host, port) {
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
		},
		Transport:    p.transport,
		ErrorHandler: p.errorHandler,
		ErrorLog:     p.errorLog,
	}
	rp.ServeHTTP(sw, r)
}

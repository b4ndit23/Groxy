package proxy

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// connectTarget extracts the authority-form target from a CONNECT request.
// A bare host without a port gets ":443" appended.
func connectTarget(r *http.Request) (string, bool) {
	target := strings.TrimSpace(r.Host)
	if target == "" && r.URL != nil {
		target = strings.TrimSpace(r.URL.Host)
	}
	if target == "" {
		return "", false
	}
	if _, _, err := net.SplitHostPort(target); err == nil {
		return target, true
	} else if strings.Contains(err.Error(), "missing port") {
		if _, _, err := net.SplitHostPort(target + ":443"); err == nil {
			return target + ":443", true
		}
	}
	return "", false
}

// serveConnect establishes a TCP tunnel for a CONNECT request.
func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	target, ok := connectTarget(r)
	if !ok {
		http.Error(w, "bad request: invalid CONNECT target", http.StatusBadRequest)
		return
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		http.Error(w, "bad request: invalid CONNECT target", http.StatusBadRequest)
		return
	}
	if p.isSelfConnectTarget(host, port) {
		http.Error(w, "refusing to proxy to myself", http.StatusBadRequest)
		return
	}

	dialer := &net.Dialer{Timeout: p.cfg.Timeout}
	upstream, err := dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		p.cfg.Logger.Warnf("CONNECT %s: dial failed: %v", target, err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "internal error: hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		p.cfg.Logger.Errorf("CONNECT %s: hijack failed: %v", target, err)
		return
	}
	if err := clientConn.SetDeadline(time.Time{}); err != nil {
		p.cfg.Logger.Warnf("CONNECT %s: clearing deadline: %v", target, err)
	}
	if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConn.Close()
		upstream.Close()
		return
	}
	if err := bufrw.Flush(); err != nil {
		clientConn.Close()
		upstream.Close()
		return
	}

	toUpstream := make(chan int64, 1)
	toClient := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(upstream, bufrw)
		halfClose(upstream)
		toUpstream <- n
	}()
	go func() {
		n, _ := io.Copy(clientConn, upstream)
		halfClose(clientConn)
		toClient <- n
	}()

	clientToUpstream := <-toUpstream
	upstreamToClient := <-toClient
	clientConn.Close()
	upstream.Close()

	p.cfg.Logger.Infof("CONNECT %s 200 %s client->upstream=%dB upstream->client=%dB",
		target, time.Since(start).Round(time.Millisecond), clientToUpstream, upstreamToClient)
}

// halfClose sends a FIN on conn when supported, leaving the read side open.
func halfClose(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

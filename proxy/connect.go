package proxy

import (
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"Groxy/telemetry"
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

// tunnelWriter forwards writes to a destination while charging the tunnel's
// byte counters in the direction of travel.
type tunnelWriter struct {
	w  io.Writer
	tw *telemetry.Tunnel
	up bool
}

func (t *tunnelWriter) Write(b []byte) (int, error) {
	n, err := t.w.Write(b)
	if t.up {
		t.tw.AddUp(int64(n))
	} else {
		t.tw.AddDown(int64(n))
	}
	return n, err
}

// serveConnect establishes a TCP tunnel for a CONNECT request.
func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ev := telemetry.Event{
		Kind:   "connect",
		Method: http.MethodConnect,
		Path:   "",
	}
	host := ""
	status := 0
	blocked := false
	var tw *telemetry.Tunnel
	defer func() {
		if tw != nil {
			// The row was recorded when the tunnel opened; finalize it in
			// place (same ID) so dashboards refresh it instead of duplicating.
			up, down := tw.Bytes()
			ev.BytesIn, ev.BytesOut = up, down
			ev.DurationMs = time.Since(start).Milliseconds()
			p.cfg.Telemetry.FinalizeEvent(ev)
			p.cfg.Telemetry.TunnelClose(tw.ID)
			return
		}
		ev.Host = host
		ev.Status = status
		ev.Blocked = blocked
		ev.DurationMs = time.Since(start).Milliseconds()
		p.record(ev)
	}()

	target, ok := connectTarget(r)
	if !ok {
		status = http.StatusBadRequest
		http.Error(w, "bad request: invalid CONNECT target", http.StatusBadRequest)
		return
	}
	parsedHost, port, err := net.SplitHostPort(target)
	if err != nil || parsedHost == "" || port == "" {
		status = http.StatusBadRequest
		http.Error(w, "bad request: invalid CONNECT target", http.StatusBadRequest)
		return
	}
	host = eventHost(parsedHost)
	if p.cfg.Policy.Blocked(host) {
		blocked = true
		status = http.StatusForbidden
		http.Error(w, "blocked by groxy rule", http.StatusForbidden)
		return
	}
	if p.isSelfConnectTarget(parsedHost, port) {
		status = http.StatusBadRequest
		http.Error(w, "refusing to proxy to myself", http.StatusBadRequest)
		return
	}

	dialer := &net.Dialer{Timeout: p.cfg.Timeout}
	upstream, err := dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		status = http.StatusBadGateway
		p.cfg.Logger.Warnf("CONNECT %s: dial failed: %v", target, err)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		status = http.StatusInternalServerError
		upstream.Close()
		http.Error(w, "internal error: hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, err := hj.Hijack()
	if err != nil {
		status = http.StatusInternalServerError
		upstream.Close()
		p.cfg.Logger.Errorf("CONNECT %s: hijack failed: %v", target, err)
		return
	}
	if err := clientConn.SetDeadline(time.Time{}); err != nil {
		p.cfg.Logger.Warnf("CONNECT %s: clearing deadline: %v", target, err)
	}
	if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		status = http.StatusInternalServerError
		clientConn.Close()
		upstream.Close()
		return
	}
	if err := bufrw.Flush(); err != nil {
		status = http.StatusInternalServerError
		clientConn.Close()
		upstream.Close()
		return
	}
	status = http.StatusOK
	tw = p.cfg.Telemetry.TunnelOpen(host, port)
	if tw != nil {
		// Record the row as soon as the tunnel opens: browsers hold HTTPS
		// tunnels open for minutes and reuse them, so logging only at close
		// makes active browsing look invisible in TRAFFIC.
		ev.Host = host
		ev.Status = status
		ev.TunnelID = tw.ID
		ev.Time = start
		ev.ID = p.record(ev)
	}

	toUpstream := make(chan int64, 1)
	toClient := make(chan int64, 1)
	go func() {
		n, _ := io.Copy(&tunnelWriter{w: upstream, tw: tw, up: true}, bufrw)
		halfClose(upstream)
		toUpstream <- n
	}()
	go func() {
		n, _ := io.Copy(&tunnelWriter{w: clientConn, tw: tw}, upstream)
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

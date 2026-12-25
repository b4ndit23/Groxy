package proxy

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"Groxy/auth"
)

// startEchoServer starts a TCP echo server on 127.0.0.1 and returns its address.
func startEchoServer(t *testing.T) string {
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
				io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// readConnectResponse reads the status line and headers of a CONNECT response.
func readConnectResponse(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header line: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	return statusLine
}

func TestConnectTunnel(t *testing.T) {
	echoAddr := startEchoServer(t)
	_, _, proxyURL := startProxy(t, nil)

	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	statusLine := readConnectResponse(t, br)
	if !strings.Contains(statusLine, "200") {
		t.Fatalf("status line = %q, want 200", statusLine)
	}

	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatalf("write tunnel data: %v", err)
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read tunnel data: %v", err)
	}
	if line != "ping\n" {
		t.Fatalf("tunnel echoed %q, want %q", line, "ping\n")
	}
}

func TestConnectRequiresAuth(t *testing.T) {
	echoAddr := startEchoServer(t)
	authenticator, err := auth.New(auth.Config{Method: "basic", Username: "u", Password: "p"})
	if err != nil {
		t.Fatalf("auth.New: %v", err)
	}
	_, _, proxyURL := startProxy(t, func(cfg *Config) { cfg.Auth = authenticator })

	// No credentials -> 407.
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr)
	br := bufio.NewReader(conn)
	statusLine := readConnectResponse(t, br)
	conn.Close()
	if !strings.Contains(statusLine, "407") {
		t.Fatalf("status line without credentials = %q, want 407", statusLine)
	}

	// Valid basic credentials -> 200 and a working tunnel.
	creds := base64.StdEncoding.EncodeToString([]byte("u:p"))
	conn, err = net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", echoAddr, echoAddr, creds)
	br = bufio.NewReader(conn)
	statusLine = readConnectResponse(t, br)
	if !strings.Contains(statusLine, "200") {
		t.Fatalf("status line with credentials = %q, want 200", statusLine)
	}
	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatalf("write tunnel data: %v", err)
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read tunnel data: %v", err)
	}
	if line != "ping\n" {
		t.Fatalf("tunnel echoed %q, want %q", line, "ping\n")
	}
}

func TestConnectBadTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	badAddr := ln.Addr().String()
	ln.Close()

	_, _, proxyURL := startProxy(t, nil)
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", badAddr, badAddr)
	br := bufio.NewReader(conn)
	statusLine := readConnectResponse(t, br)
	if !strings.Contains(statusLine, "502") {
		t.Fatalf("status line = %q, want 502", statusLine)
	}
}

func TestConnectSelfLoop(t *testing.T) {
	_, _, proxyURL := startProxy(t, nil)
	conn, err := net.Dial("tcp", proxyURL.Host)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", proxyURL.Host, proxyURL.Host)
	br := bufio.NewReader(conn)
	statusLine := readConnectResponse(t, br)
	if !strings.Contains(statusLine, "400") {
		t.Fatalf("status line = %q, want 400", statusLine)
	}
}

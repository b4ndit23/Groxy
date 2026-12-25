package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"Groxy/auth"
	"Groxy/logger"
	"Groxy/proxy"
	"Groxy/servers"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "Address to listen on (host:port)")
	targetStr := flag.String("t", "", "Reverse-proxy target URL (empty = forward proxy mode)")
	timeout := flag.Duration("timeout", 30*time.Second, "Upstream response header timeout")
	customHeader := flag.String("H", "", `Custom header added to outgoing requests ("Name: value")`)
	authMethod := flag.String("auth-method", "none", "Authentication method: none|token|basic")
	authTokens := flag.String("auth-tokens", "", "Comma-separated bearer tokens (token auth)")
	authUsername := flag.String("auth-username", "", "Username (basic auth)")
	authPassword := flag.String("auth-password", "", "Password (basic auth)")
	logLevel := flag.String("log-level", "info", "Log level: debug|info|warn|error")
	flag.Parse()

	lvl, err := logger.ParseLevel(*logLevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "groxy: %v\n", err)
		os.Exit(1)
	}
	lg := logger.New(os.Stderr, lvl)

	authn, err := auth.New(auth.Config{
		Method:   *authMethod,
		Tokens:   splitTokens(*authTokens),
		Username: *authUsername,
		Password: *authPassword,
	})
	if err != nil {
		fatal(err)
	}

	var target *url.URL
	if *targetStr != "" {
		target, err = url.Parse(*targetStr)
		if err != nil {
			fatal(fmt.Errorf("invalid target URL %q: %v", *targetStr, err))
		}
		if (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" {
			fatal(fmt.Errorf("invalid target URL %q: require http or https scheme and host", *targetStr))
		}
	}

	p, err := proxy.New(proxy.Config{
		Target:       target,
		Timeout:      *timeout,
		Logger:       lg,
		Auth:         authn,
		CustomHeader: *customHeader,
		ListenAddr:   *listen,
	})
	if err != nil {
		fatal(err)
	}

	srv := servers.New(*listen, p.Handler())
	if err := srv.Start(); err != nil {
		fatal(err)
	}
	if target != nil {
		lg.Infof("groxy listening on %s (reverse proxy -> %s)", srv.Addr(), target.String())
	} else {
		lg.Infof("groxy listening on %s (forward proxy: HTTP + CONNECT)", srv.Addr())
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		lg.Infof("received signal %v, shutting down", sig)
	case err := <-srv.Err():
		lg.Errorf("server error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		lg.Errorf("server shutdown error: %v", err)
	}
	p.Close()
	lg.Infof("groxy stopped")
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "groxy: %v\n", err)
	os.Exit(1)
}

func splitTokens(s string) []string {
	var tokens []string
	for _, part := range strings.Split(s, ",") {
		if tok := strings.TrimSpace(part); tok != "" {
			tokens = append(tokens, tok)
		}
	}
	return tokens
}

package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"Groxy/auth"
	"Groxy/dashboard"
	"Groxy/logger"
	"Groxy/policy"
	"Groxy/proxy"
	"Groxy/servers"
	"Groxy/telemetry"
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
	dashboardAddr := flag.String("dashboard", "127.0.0.1:8081", "Dashboard listen address (empty disables the dashboard)")
	settings := flag.String("settings", "", `Settings JSON path (empty = os.UserConfigDir()/groxy/settings.json; "off" = in-memory only)`)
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

	settingsPath := resolveSettingsPath(*settings, lg)
	pol, err := policy.New(settingsPath)
	if err != nil {
		fatal(err)
	}
	tel := telemetry.New(1000)

	p, err := proxy.New(proxy.Config{
		Target:       target,
		Timeout:      *timeout,
		Logger:       lg,
		Auth:         authn,
		CustomHeader: *customHeader,
		ListenAddr:   *listen,
		Telemetry:    tel,
		Policy:       pol,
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

	var dashSrv *servers.Server
	if *dashboardAddr != "" {
		mode := "forward"
		if target != nil {
			mode = "reverse"
		}
		dash, err := dashboard.New(dashboard.Config{
			Listen:       *dashboardAddr,
			Logger:       lg,
			Telemetry:    tel,
			Policy:       pol,
			Mode:         mode,
			ProxyAddr:    *listen,
			SettingsPath: settingsPath,
			Version:      "dev",
		})
		if err != nil {
			fatal(err)
		}
		dashSrv = servers.New(*dashboardAddr, dash.Handler())
		if err := dashSrv.Start(); err != nil {
			fatal(err)
		}
		lg.Infof("groxy dashboard on http://%s/ (open in your browser)", dashSrv.Addr())
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	var dashErr <-chan error
	if dashSrv != nil {
		dashErr = dashSrv.Err()
	}

	select {
	case sig := <-sigCh:
		lg.Infof("received signal %v, shutting down", sig)
	case err := <-srv.Err():
		lg.Errorf("server error: %v", err)
	case err := <-dashErr:
		lg.Errorf("dashboard server error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		lg.Errorf("server shutdown error: %v", err)
	}
	if dashSrv != nil {
		if err := dashSrv.Shutdown(ctx); err != nil {
			lg.Errorf("dashboard shutdown error: %v", err)
		}
	}
	p.Close()
	lg.Infof("groxy stopped")
}

// resolveSettingsPath maps the -settings flag to a loadable path. Empty picks
// the per-user config directory, "off" forces in-memory settings, and any other
// value is used verbatim.
func resolveSettingsPath(flagValue string, lg *logger.Logger) string {
	switch flagValue {
	case "off":
		return ""
	case "":
	default:
		return flagValue
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		lg.Warnf("cannot determine user config dir (%v); using in-memory settings", err)
		return ""
	}
	return filepath.Join(dir, "groxy", "settings.json")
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

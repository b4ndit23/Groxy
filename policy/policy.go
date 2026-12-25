// Package policy stores Groxy's dashboard-editable runtime settings: block
// patterns, a User-Agent override and a pause switch. State can optionally be
// persisted as JSON so a restart retains the operator's rules.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

const (
	maxPatternLen   = 253
	maxUserAgentLen = 512
)

// State is the dashboard/API view of the policy; the JSON names are the API contract.
type State struct {
	BlockedHosts []string `json:"blocked_hosts"`
	UserAgent    string   `json:"user_agent"`
	Paused       bool     `json:"paused"`
}

// Policy is a mutex-guarded settings store. An empty path means in-memory only.
type Policy struct {
	mu     sync.Mutex
	path   string
	hosts  []string
	ua     string
	paused bool
}

// New loads settings from path when it exists; a missing file yields empty
// state and no error. An empty path keeps the policy in-memory.
func New(path string) (*Policy, error) {
	p := &Policy{path: path, hosts: []string{}}
	if path == "" {
		return p, nil
	}

	info, err := os.Stat(path)
	switch {
	case err == nil:
		if info.IsDir() {
			return nil, fmt.Errorf("policy: settings path %q is a directory", path)
		}
		// A settings file writable by group or others could have been altered
		// by another local user; refuse it rather than trusting its contents.
		if info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("policy: refusing settings %q with writable permissions %04o", path, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("policy: read settings: %w", err)
		}
		var st State
		if err := json.Unmarshal(data, &st); err != nil {
			return nil, fmt.Errorf("policy: parse settings: %w", err)
		}
		hosts := make([]string, 0, len(st.BlockedHosts))
		seen := make(map[string]struct{}, len(st.BlockedHosts))
		for _, raw := range st.BlockedHosts {
			pat, err := normalizePattern(raw)
			if err != nil {
				return nil, err
			}
			if _, dup := seen[pat]; dup {
				continue
			}
			seen[pat] = struct{}{}
			hosts = append(hosts, pat)
		}
		ua, err := normalizeUserAgent(st.UserAgent)
		if err != nil {
			return nil, err
		}
		p.hosts = hosts
		p.ua = ua
		p.paused = st.Paused
		// Tighten a loaded file once it is trusted; failure is not fatal since
		// the next persist will recreate it with 0600 anyway.
		_ = os.Chmod(path, 0o600)
	case errors.Is(err, os.ErrNotExist):
		// No settings file yet: start empty and create it on first mutation.
	default:
		return nil, fmt.Errorf("policy: stat settings: %w", err)
	}
	return p, nil
}

// Snapshot returns a deep copy so callers cannot mutate internal state.
func (p *Policy) Snapshot() State {
	if p == nil {
		return State{BlockedHosts: []string{}}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stateLocked()
}

func (p *Policy) stateLocked() State {
	hosts := make([]string, len(p.hosts))
	copy(hosts, p.hosts)
	return State{BlockedHosts: hosts, UserAgent: p.ua, Paused: p.paused}
}

func (p *Policy) Paused() bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.paused
}

func (p *Policy) UserAgent() string {
	if p == nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ua
}

// Blocked reports whether host matches any block pattern. A missing host never matches.
func (p *Policy) Blocked(host string) bool {
	if p == nil {
		return false
	}
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, pat := range p.hosts {
		if ok, err := path.Match(pat, host); err == nil && ok {
			return true
		}
	}
	return false
}

// normalizeHost strips an optional :port, lowercases and drops trailing root dots
// so "Example.COM.:443" matches the same rules as "example.com".
func normalizeHost(host string) string {
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	host = strings.TrimRight(host, ".")
	return host
}

func (p *Policy) SetPaused(paused bool) error {
	if p == nil {
		return errors.New("policy: nil policy")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.stateLocked()
	next.Paused = paused
	if err := p.persist(next); err != nil {
		return err
	}
	p.paused = paused
	return nil
}

func (p *Policy) SetUserAgent(ua string) error {
	if p == nil {
		return errors.New("policy: nil policy")
	}
	norm, err := normalizeUserAgent(ua)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	next := p.stateLocked()
	next.UserAgent = norm
	if err := p.persist(next); err != nil {
		return err
	}
	p.ua = norm
	return nil
}

func (p *Policy) AddBlock(pattern string) (added bool, err error) {
	if p == nil {
		return false, errors.New("policy: nil policy")
	}
	norm, err := normalizePattern(pattern)
	if err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.hosts {
		if h == norm {
			return false, nil
		}
	}
	next := p.stateLocked()
	next.BlockedHosts = append(next.BlockedHosts, norm)
	if err := p.persist(next); err != nil {
		return false, err
	}
	p.hosts = next.BlockedHosts
	return true, nil
}

func (p *Policy) RemoveBlock(pattern string) (removed bool, err error) {
	if p == nil {
		return false, errors.New("policy: nil policy")
	}
	norm, err := normalizePattern(pattern)
	if err != nil {
		return false, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	idx := -1
	for i, h := range p.hosts {
		if h == norm {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, nil
	}
	hosts := make([]string, 0, len(p.hosts)-1)
	hosts = append(hosts, p.hosts[:idx]...)
	hosts = append(hosts, p.hosts[idx+1:]...)
	state := State{BlockedHosts: hosts, UserAgent: p.ua, Paused: p.paused}
	if err := p.persist(state); err != nil {
		return false, err
	}
	p.hosts = hosts
	return true, nil
}

// normalizePattern trims, lowercases and validates a block glob so stored
// patterns are canonical and safe to hand to path.Match.
func normalizePattern(pattern string) (string, error) {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "" {
		return "", errors.New("policy: block pattern is empty")
	}
	if len(pat) > maxPatternLen {
		return "", fmt.Errorf("policy: block pattern is longer than %d characters", maxPatternLen)
	}
	hasAlnum := false
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			hasAlnum = true
		case c == '.', c == '*', c == '_', c == '-':
		default:
			return "", fmt.Errorf("policy: block pattern %q contains invalid character %q", pat, c)
		}
	}
	if !hasAlnum {
		// Patterns like "*" or "***" would silently block every host.
		return "", fmt.Errorf("policy: block pattern %q must contain a letter or digit", pat)
	}
	return pat, nil
}

// normalizeUserAgent trims surrounding whitespace and rejects CR/LF (header
// injection) and oversized values. An empty result clears the override.
func normalizeUserAgent(ua string) (string, error) {
	if strings.ContainsAny(ua, "\r\n") {
		return "", errors.New("policy: user agent must not contain CR or LF")
	}
	ua = strings.TrimSpace(ua)
	if len(ua) > maxUserAgentLen {
		return "", fmt.Errorf("policy: user agent is longer than %d bytes", maxUserAgentLen)
	}
	return ua, nil
}

// persist writes st atomically (temp file + rename in the same directory) with
// mode 0600. It is called with p.mu held, before p's fields are updated.
func (p *Policy) persist(st State) error {
	if p.path == "" {
		return nil
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("policy: encode settings: %w", err)
	}
	dir := filepath.Dir(p.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("policy: create settings directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".settings-*.tmp")
	if err != nil {
		return fmt.Errorf("policy: create temp settings file: %w", err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		_ = tmp.Close()
		_ = os.Remove(name)
		return fmt.Errorf("policy: write settings: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("policy: write settings: %w", err)
	}
	if err := os.Rename(name, p.path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("policy: replace settings file: %w", err)
	}
	return nil
}

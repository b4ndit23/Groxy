package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
)

// Authenticator reports whether an incoming request carries valid credentials.
type Authenticator interface {
	Authenticate(r *http.Request) bool
}

// Config selects and configures an authentication method.
type Config struct {
	Method   string   // "none" | "token" | "basic"
	Tokens   []string // valid bearer tokens ("token")
	Username string   // "basic"
	Password string   // "basic"
}

// New validates cfg and returns an Authenticator.
// Unknown methods and missing/blank credentials are errors (fail closed).
func New(cfg Config) (Authenticator, error) {
	switch cfg.Method {
	case "none":
		return noneAuth{}, nil
	case "token":
		digests := make([][32]byte, 0, len(cfg.Tokens))
		if len(cfg.Tokens) == 0 {
			return nil, fmt.Errorf("auth: token method requires at least one token")
		}
		for _, tok := range cfg.Tokens {
			if strings.TrimSpace(tok) == "" {
				return nil, fmt.Errorf("auth: token must not be blank")
			}
			digests = append(digests, sha256.Sum256([]byte(tok)))
		}
		return tokenAuth{digests: digests}, nil
	case "basic":
		if strings.TrimSpace(cfg.Username) == "" || strings.TrimSpace(cfg.Password) == "" {
			return nil, fmt.Errorf("auth: basic method requires username and password")
		}
		return basicAuth{
			username: sha256.Sum256([]byte(cfg.Username)),
			password: sha256.Sum256([]byte(cfg.Password)),
		}, nil
	default:
		return nil, fmt.Errorf("auth: unknown method %q", cfg.Method)
	}
}

// credentialHeader returns the proxy credentials if present, else the origin
// credentials.
func credentialHeader(r *http.Request) string {
	if v := r.Header.Get("Proxy-Authorization"); v != "" {
		return v
	}
	return r.Header.Get("Authorization")
}

// digestCompare compares two precomputed SHA-256 digests in constant time.
func digestCompare(a, b [32]byte) bool {
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

type noneAuth struct{}

func (noneAuth) Authenticate(*http.Request) bool { return true }

type tokenAuth struct {
	digests [][32]byte
}

func (a tokenAuth) Authenticate(r *http.Request) bool {
	header := credentialHeader(r)
	if header == "" {
		return false
	}
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	token := strings.TrimSpace(rest)
	if token == "" {
		return false
	}
	presented := sha256.Sum256([]byte(token))
	var match int
	for _, d := range a.digests {
		match |= subtle.ConstantTimeCompare(presented[:], d[:])
	}
	return match == 1
}

type basicAuth struct {
	username [32]byte
	password [32]byte
}

func (a basicAuth) Authenticate(r *http.Request) bool {
	header := credentialHeader(r)
	if header == "" {
		return false
	}
	scheme, rest, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest))
	if err != nil {
		return false
	}
	user, pass, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return false
	}
	userOK := digestCompare(sha256.Sum256([]byte(user)), a.username)
	passOK := digestCompare(sha256.Sum256([]byte(pass)), a.password)
	return userOK && passOK
}

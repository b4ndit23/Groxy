package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewErrors(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
	}{
		{name: "unknown method", cfg: Config{Method: "digest"}},
		{name: "empty method", cfg: Config{}},
		{name: "token list empty", cfg: Config{Method: "token"}},
		{name: "token list only blanks", cfg: Config{Method: "token", Tokens: []string{" ", "\t"}}},
		{name: "token list has blank", cfg: Config{Method: "token", Tokens: []string{"good", "  "}}},
		{name: "basic missing user", cfg: Config{Method: "basic", Password: "secret"}},
		{name: "basic missing password", cfg: Config{Method: "basic", Username: "alice"}},
		{name: "basic both missing", cfg: Config{Method: "basic"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := New(tt.cfg)
			if err == nil {
				t.Fatalf("New(%+v) succeeded, want error", tt.cfg)
			}
			if a != nil {
				t.Fatalf("New(%+v) returned non-nil authenticator with error", tt.cfg)
			}
		})
	}
}

func TestNoneAuth(t *testing.T) {
	a, err := New(Config{Method: "none"})
	if err != nil {
		t.Fatalf("New(none): %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	if !a.Authenticate(r) {
		t.Fatal("none auth rejected header-less request")
	}
}

func TestTokenAuth(t *testing.T) {
	a, err := New(Config{Method: "token", Tokens: []string{"tok-one", "tok-two"}})
	if err != nil {
		t.Fatalf("New(token): %v", err)
	}

	tests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{
			name:    "correct token via Authorization",
			headers: map[string]string{"Authorization": "Bearer tok-one"},
			want:    true,
		},
		{
			name:    "correct second token via Authorization",
			headers: map[string]string{"Authorization": "Bearer tok-two"},
			want:    true,
		},
		{
			name:    "correct token via Proxy-Authorization",
			headers: map[string]string{"Proxy-Authorization": "Bearer tok-one"},
			want:    true,
		},
		{
			name:    "scheme case-insensitive",
			headers: map[string]string{"Authorization": "bEaReR tok-one"},
			want:    true,
		},
		{
			name:    "wrong token",
			headers: map[string]string{"Authorization": "Bearer wrong"},
			want:    false,
		},
		{
			name:    "missing header",
			headers: nil,
			want:    false,
		},
		{
			name:    "basic scheme rejected",
			headers: map[string]string{"Authorization": "Basic dXNlcjpwYXNz"},
			want:    false,
		},
		{
			name:    "bearer without token rejected",
			headers: map[string]string{"Authorization": "Bearer "},
			want:    false,
		},
		{
			name: "proxy header takes precedence over authorization",
			headers: map[string]string{
				"Proxy-Authorization": "Bearer wrong",
				"Authorization":       "Bearer tok-one",
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			for k, v := range tt.headers {
				r.Header.Set(k, v)
			}
			if got := a.Authenticate(r); got != tt.want {
				t.Fatalf("Authenticate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestBasicAuth(t *testing.T) {
	a, err := New(Config{Method: "basic", Username: "alice", Password: "s3cret:pass"})
	if err != nil {
		t.Fatalf("New(basic): %v", err)
	}
	encode := func(user, pass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	}

	tests := []struct {
		name    string
		headers map[string]string
		want    bool
	}{
		{
			name:    "correct creds via Proxy-Authorization",
			headers: map[string]string{"Proxy-Authorization": encode("alice", "s3cret:pass")},
			want:    true,
		},
		{
			name:    "correct creds via Authorization",
			headers: map[string]string{"Authorization": encode("alice", "s3cret:pass")},
			want:    true,
		},
		{
			name:    "scheme case-insensitive",
			headers: map[string]string{"Authorization": "bAsIc " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret:pass"))},
			want:    true,
		},
		{
			name:    "wrong password",
			headers: map[string]string{"Authorization": encode("alice", "wrong")},
			want:    false,
		},
		{
			name:    "wrong user",
			headers: map[string]string{"Authorization": encode("bob", "s3cret:pass")},
			want:    false,
		},
		{
			name:    "missing header",
			headers: nil,
			want:    false,
		},
		{
			name:    "bearer scheme rejected",
			headers: map[string]string{"Authorization": "Bearer tok-one"},
			want:    false,
		},
		{
			name:    "invalid base64 rejected",
			headers: map[string]string{"Authorization": "Basic !!!not-base64!!!"},
			want:    false,
		},
		{
			name:    "payload without colon rejected",
			headers: map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("alice"))},
			want:    false,
		},
		{
			name: "proxy header takes precedence over authorization",
			headers: map[string]string{
				"Proxy-Authorization": encode("alice", "wrong"),
				"Authorization":       encode("alice", "s3cret:pass"),
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			for k, v := range tt.headers {
				r.Header.Set(k, v)
			}
			if got := a.Authenticate(r); got != tt.want {
				t.Fatalf("Authenticate() = %v, want %v", got, tt.want)
			}
		})
	}
}

package servers

import (
	"context"
	"io"
	"net/http"
	"testing"
)

func TestServerStartServeShutdown(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	srv := New("127.0.0.1:0", handler)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	t.Run("serves handler on listener address", func(t *testing.T) {
		resp, err := http.Get("http://" + srv.Addr())
		if err != nil {
			t.Fatalf("GET error = %v", err)
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("ReadAll error = %v", err)
		}
		if string(body) != "ok" {
			t.Errorf("body = %q, want %q", body, "ok")
		}
	})

	t.Run("shutdown returns nil", func(t *testing.T) {
		if err := srv.Shutdown(context.Background()); err != nil {
			t.Errorf("Shutdown() error = %v, want nil", err)
		}
	})
}

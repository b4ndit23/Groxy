package policy

import (
	"strings"
	"testing"
)

func TestUserAgentPresetsShape(t *testing.T) {
	presets := UserAgentPresets()
	if len(presets) != 13 {
		t.Fatalf("len(UserAgentPresets()) = %d, want 13", len(presets))
	}
	labels := make(map[string]bool, len(presets))
	values := make(map[string]bool, len(presets))
	for _, p := range presets {
		if strings.TrimSpace(p.Label) == "" {
			t.Errorf("preset with empty label: %+v", p)
		}
		if p.Value == "" || strings.TrimSpace(p.Value) != p.Value {
			t.Errorf("preset %q has empty or padded value", p.Label)
		}
		if strings.ContainsAny(p.Value, "\r\n") {
			t.Errorf("preset %q value contains a line break", p.Label)
		}
		if len(p.Value) > maxUserAgentLen {
			t.Errorf("preset %q value is %d bytes, over the %d limit", p.Label, len(p.Value), maxUserAgentLen)
		}
		if !strings.HasPrefix(p.Value, "Mozilla/5.0 ") {
			t.Errorf("preset %q value does not look like a browser UA: %q", p.Label, p.Value)
		}
		if labels[p.Label] {
			t.Errorf("duplicate preset label %q", p.Label)
		}
		if values[p.Value] {
			t.Errorf("duplicate preset value for %q", p.Label)
		}
		labels[p.Label] = true
		values[p.Value] = true
	}
}

func TestUserAgentPresetsAcceptedByPolicy(t *testing.T) {
	p, err := New("")
	if err != nil {
		t.Fatalf("New(\"\"): %v", err)
	}
	for _, preset := range UserAgentPresets() {
		if err := p.SetUserAgent(preset.Value); err != nil {
			t.Errorf("SetUserAgent(%q): %v", preset.Label, err)
			continue
		}
		if got := p.Snapshot().UserAgent; got != preset.Value {
			t.Errorf("Snapshot().UserAgent = %q after saving %q", got, preset.Label)
		}
	}
	if err := p.SetUserAgent(""); err != nil {
		t.Fatalf("SetUserAgent(\"\"): %v", err)
	}
	if got := p.Snapshot().UserAgent; got != "" {
		t.Errorf("Snapshot().UserAgent = %q after clearing, want empty", got)
	}
}

func TestUserAgentPresetsNoSharedStorage(t *testing.T) {
	first := UserAgentPresets()
	first[0].Label = "mutated"
	first[0].Value = "mutated"
	second := UserAgentPresets()
	if second[0].Label == "mutated" || second[0].Value == "mutated" {
		t.Fatalf("UserAgentPresets returned shared storage: %+v", second[0])
	}
}

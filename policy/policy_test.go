package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func mustNew(t *testing.T, path string) *Policy {
	t.Helper()
	p, err := New(path)
	if err != nil {
		t.Fatalf("New(%q) = %v", path, err)
	}
	return p
}

func assertPolicyErr(t *testing.T, err error, context string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: expected error, got nil", context)
		return
	}
	if !strings.HasPrefix(err.Error(), "policy: ") {
		t.Errorf("%s: error %q lacks %q prefix", context, err.Error(), "policy: ")
	}
}

func TestPatternValidation(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com"},
		{"  Example.COM  ", "example.com"},
		{"*.DoubleClick.net", "*.doubleclick.net"},
		{"*ads*", "*ads*"},
		{"a_b-1.example", "a_b-1.example"},
		{"0", "0"},
		{"..a", "..a"},
		{strings.Repeat("a", 253), strings.Repeat("a", 253)},
	}
	for _, tc := range valid {
		p := mustNew(t, "")
		added, err := p.AddBlock(tc.in)
		if err != nil || !added {
			t.Errorf("AddBlock(%q) = (%v, %v), want (true, nil)", tc.in, added, err)
			continue
		}
		st := p.Snapshot()
		if len(st.BlockedHosts) != 1 || st.BlockedHosts[0] != tc.want {
			t.Errorf("AddBlock(%q) stored %v, want [%q]", tc.in, st.BlockedHosts, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"*",
		"***",
		".",
		"..",
		"-",
		"_",
		"a/b",
		"a b",
		"exa\tmple",
		"good.example/path",
		"bücher.example",
		"a+example.com",
		"a?example.com",
		"a[0-9].example",
		"a:80",
		"ads,example.com",
		strings.Repeat("a", 254),
	}
	for _, in := range invalid {
		p := mustNew(t, "")
		added, err := p.AddBlock(in)
		if added || err == nil {
			t.Errorf("AddBlock(%q) = (%v, %v), want (false, error)", in, added, err)
			continue
		}
		assertPolicyErr(t, err, fmt.Sprintf("AddBlock(%q)", in))
		if st := p.Snapshot(); len(st.BlockedHosts) != 0 {
			t.Errorf("AddBlock(%q) changed state to %v", in, st.BlockedHosts)
		}
	}
}

func TestBlockedMatching(t *testing.T) {
	p := mustNew(t, "")
	for _, pat := range []string{"*.doubleclick.net", "ads.example.com", "*tracker*", "bad_host-1.test"} {
		if added, err := p.AddBlock(pat); err != nil || !added {
			t.Fatalf("AddBlock(%q) = (%v, %v)", pat, added, err)
		}
	}

	cases := []struct {
		host string
		want bool
	}{
		{"sub.doubleclick.net", true},
		{"a.b.doubleclick.net", true},
		{"SUBDOMAIN.DOUBLECLICK.NET", true},
		{"sub.doubleclick.net:8080", true},
		{"sub.doubleclick.net.:443", true},
		{"doubleclick.net", false},  // glob does not cover the apex
		{"doubleclick.net.", false}, // apex still not covered after dot trim
		{"ads.example.com", true},
		{"ADS.EXAMPLE.COM:80", true},
		{"ads.example.com.evil.test", false},
		{"mytracker123.example", true},
		{"tracker", true},
		{"bad_host-1.test", true},
		{"bad-host-1.test", false},
		{"unrelated.example", false},
		{"", false},
		{":443", false},
	}
	for _, tc := range cases {
		if got := p.Blocked(tc.host); got != tc.want {
			t.Errorf("Blocked(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	// Empty host stays false even with a permissive-looking rule set.
	q := mustNew(t, "")
	if added, err := q.AddBlock("*example*"); err != nil || !added {
		t.Fatalf("AddBlock = (%v, %v)", added, err)
	}
	if q.Blocked("") {
		t.Error("Blocked(\"\") = true, want false")
	}
}

func TestAddDuplicateRemoveOrder(t *testing.T) {
	p := mustNew(t, "")

	added, err := p.AddBlock("Example.com")
	if err != nil || !added {
		t.Fatalf("first AddBlock = (%v, %v)", added, err)
	}
	added, err = p.AddBlock(" example.COM ")
	if added || err != nil {
		t.Errorf("duplicate AddBlock = (%v, %v), want (false, nil)", added, err)
	}
	if st := p.Snapshot(); len(st.BlockedHosts) != 1 {
		t.Errorf("after duplicate, hosts = %v, want 1 entry", st.BlockedHosts)
	}

	removed, err := p.RemoveBlock("missing.example")
	if removed || err != nil {
		t.Errorf("RemoveBlock(missing) = (%v, %v), want (false, nil)", removed, err)
	}
	removed, err = p.RemoveBlock(" nope ")
	if removed || err != nil {
		t.Errorf("RemoveBlock(unlisted) = (%v, %v), want (false, nil)", removed, err)
	}

	removed, err = p.RemoveBlock(" EXAMPLE.com ")
	if !removed || err != nil {
		t.Errorf("RemoveBlock(existing) = (%v, %v), want (true, nil)", removed, err)
	}
	st := p.Snapshot()
	if st.BlockedHosts == nil || len(st.BlockedHosts) != 0 {
		t.Errorf("after remove, hosts = %#v, want non-nil empty slice", st.BlockedHosts)
	}

	// Order: insertion order survives removals; re-adds append at the end.
	for _, pat := range []string{"a.example", "b.example", "c.example"} {
		if added, err := p.AddBlock(pat); err != nil || !added {
			t.Fatalf("AddBlock(%q) = (%v, %v)", pat, added, err)
		}
	}
	if removed, err := p.RemoveBlock("b.example"); err != nil || !removed {
		t.Fatalf("RemoveBlock(b.example) = (%v, %v)", removed, err)
	}
	if added, err := p.AddBlock("b.example"); err != nil || !added {
		t.Fatalf("re-AddBlock(b.example) = (%v, %v)", added, err)
	}
	st = p.Snapshot()
	want := []string{"a.example", "c.example", "b.example"}
	if len(st.BlockedHosts) != len(want) {
		t.Fatalf("hosts = %v, want %v", st.BlockedHosts, want)
	}
	for i := range want {
		if st.BlockedHosts[i] != want[i] {
			t.Errorf("hosts[%d] = %q, want %q", i, st.BlockedHosts[i], want[i])
		}
	}

	if removed, err := p.RemoveBlock("*"); err == nil || removed {
		t.Errorf("RemoveBlock(invalid) = (%v, %v), want (false, error)", removed, err)
	} else {
		assertPolicyErr(t, err, "RemoveBlock(invalid)")
	}
}

func TestSnapshotDeepCopy(t *testing.T) {
	p := mustNew(t, "")
	if added, err := p.AddBlock("keep.example"); err != nil || !added {
		t.Fatalf("AddBlock = (%v, %v)", added, err)
	}
	st := p.Snapshot()
	if st.BlockedHosts == nil {
		t.Fatal("Snapshot().BlockedHosts is nil")
	}
	st.BlockedHosts[0] = "mutated.example"
	st.Paused = true
	st.UserAgent = "mutated"
	if !p.Blocked("keep.example") || p.Blocked("mutated.example") {
		t.Error("Snapshot copy mutated the policy hosts")
	}
	if p.Paused() || p.UserAgent() != "" {
		t.Error("Snapshot copy mutated pause/user-agent")
	}
	empty := mustNew(t, "").Snapshot()
	if empty.BlockedHosts == nil {
		t.Error("fresh Snapshot().BlockedHosts is nil")
	}
}

func TestUserAgentValidation(t *testing.T) {
	p := mustNew(t, "")

	if got := p.UserAgent(); got != "" {
		t.Fatalf("initial UserAgent = %q, want empty", got)
	}
	if err := p.SetUserAgent("  Mozilla/5.0 (X11; Linux)  "); err != nil {
		t.Fatalf("SetUserAgent(valid) = %v", err)
	}
	if got := p.UserAgent(); got != "Mozilla/5.0 (X11; Linux)" {
		t.Errorf("UserAgent = %q, want trimmed value", got)
	}
	if st := p.Snapshot(); st.UserAgent != "Mozilla/5.0 (X11; Linux)" {
		t.Errorf("Snapshot().UserAgent = %q", st.UserAgent)
	}

	invalid := []string{
		"bad\r\nX-Injected: 1",
		"line\nbreak",
		"carriage\rreturn",
		strings.Repeat("A", 513),
	}
	for _, ua := range invalid {
		err := p.SetUserAgent(ua)
		if err == nil {
			t.Errorf("SetUserAgent(%q) = nil, want error", ua)
			continue
		}
		assertPolicyErr(t, err, fmt.Sprintf("SetUserAgent(%q)", ua))
		if got := p.UserAgent(); got != "Mozilla/5.0 (X11; Linux)" {
			t.Errorf("failed SetUserAgent(%q) changed state to %q", ua, got)
		}
	}

	if err := p.SetUserAgent(strings.Repeat("B", 512)); err != nil {
		t.Errorf("SetUserAgent(512 bytes) = %v, want nil", err)
	}
	if got := p.UserAgent(); got != strings.Repeat("B", 512) {
		t.Errorf("512-byte UA not stored intact")
	}

	if err := p.SetUserAgent("   "); err != nil {
		t.Errorf("SetUserAgent(blank) = %v, want nil", err)
	}
	if got := p.UserAgent(); got != "" {
		t.Errorf("blank SetUserAgent left %q, want empty", got)
	}
	if st := p.Snapshot(); st.UserAgent != "" {
		t.Errorf("Snapshot().UserAgent = %q after clear", st.UserAgent)
	}
}

func TestPauseToggle(t *testing.T) {
	p := mustNew(t, "")
	if p.Paused() {
		t.Fatal("new policy is paused")
	}
	if err := p.SetPaused(true); err != nil {
		t.Fatalf("SetPaused(true) = %v", err)
	}
	if !p.Paused() || !p.Snapshot().Paused {
		t.Error("policy not paused after SetPaused(true)")
	}
	if err := p.SetPaused(false); err != nil {
		t.Fatalf("SetPaused(false) = %v", err)
	}
	if p.Paused() || p.Snapshot().Paused {
		t.Error("policy still paused after SetPaused(false)")
	}
}

func TestPersistenceRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "groxy", "settings.json")

	p := mustNew(t, path)
	if st := p.Snapshot(); st.BlockedHosts == nil || len(st.BlockedHosts) != 0 || st.UserAgent != "" || st.Paused {
		t.Fatalf("initial loaded state = %+v, want empty", st)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("New on missing file created %q (err=%v)", path, err)
	}

	if err := p.SetPaused(true); err != nil {
		t.Fatalf("SetPaused = %v", err)
	}
	if err := p.SetUserAgent(" GroxyUA/1.0 "); err != nil {
		t.Fatalf("SetUserAgent = %v", err)
	}
	for _, pat := range []string{"*.DoubleClick.net", "ads.example.com"} {
		if added, err := p.AddBlock(pat); err != nil || !added {
			t.Fatalf("AddBlock(%q) = (%v, %v)", pat, added, err)
		}
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat settings: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("settings file mode = %04o, want 0600", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatalf("stat settings dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm&0o077 != 0 {
		t.Errorf("settings dir mode = %04o, want no group/other bits", perm)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("persisted JSON invalid: %v (%s)", err, raw)
	}
	for _, key := range []string{"blocked_hosts", "user_agent", "paused"} {
		if _, ok := keys[key]; !ok {
			t.Errorf("persisted JSON missing key %q: %s", key, raw)
		}
	}

	q := mustNew(t, path)
	st := q.Snapshot()
	if !st.Paused || st.UserAgent != "GroxyUA/1.0" {
		t.Errorf("reloaded state = %+v", st)
	}
	wantHosts := []string{"*.doubleclick.net", "ads.example.com"}
	if len(st.BlockedHosts) != len(wantHosts) {
		t.Fatalf("reloaded hosts = %v, want %v", st.BlockedHosts, wantHosts)
	}
	for i := range wantHosts {
		if st.BlockedHosts[i] != wantHosts[i] {
			t.Errorf("reloaded hosts[%d] = %q, want %q", i, st.BlockedHosts[i], wantHosts[i])
		}
	}
	if !q.Blocked("img.doubleclick.net") || !q.Blocked("ADS.EXAMPLE.COM") {
		t.Error("reloaded policy does not match persisted patterns")
	}

	// Mutations on a reloaded policy persist atomically and keep mode 0600.
	if err := q.SetPaused(false); err != nil {
		t.Fatalf("q.SetPaused = %v", err)
	}
	if removed, err := q.RemoveBlock("ads.example.com"); err != nil || !removed {
		t.Fatalf("q.RemoveBlock = (%v, %v)", removed, err)
	}
	if added, err := q.AddBlock("extra.test"); err != nil || !added {
		t.Fatalf("q.AddBlock = (%v, %v)", added, err)
	}
	info, err = os.Stat(path)
	if err != nil {
		t.Fatalf("stat after mutations: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("settings file mode after rewrite = %04o, want 0600", perm)
	}
	r := mustNew(t, path)
	st = r.Snapshot()
	if st.Paused || st.UserAgent != "GroxyUA/1.0" {
		t.Errorf("second reload state = %+v", st)
	}
	wantHosts = []string{"*.doubleclick.net", "extra.test"}
	if len(st.BlockedHosts) != len(wantHosts) || st.BlockedHosts[0] != wantHosts[0] || st.BlockedHosts[1] != wantHosts[1] {
		t.Errorf("second reload hosts = %v, want %v", st.BlockedHosts, wantHosts)
	}
}

func TestInMemoryPolicyNeverWrites(t *testing.T) {
	base := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(base); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(orig) })

	p := mustNew(t, "")
	if err := p.SetPaused(true); err != nil {
		t.Fatal(err)
	}
	if err := p.SetUserAgent("in-memory/1"); err != nil {
		t.Fatal(err)
	}
	if added, err := p.AddBlock("example.com"); err != nil || !added {
		t.Fatalf("AddBlock = (%v, %v)", added, err)
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("in-memory policy wrote files: %v", entries)
	}
}

func TestNewRejectsWritableSettingsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	content := `{"blocked_hosts":["example.com"],"user_agent":"UA/1","paused":true}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, mode := range []os.FileMode{0o666, 0o620, 0o602, 0o622, 0o664} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := New(path); err == nil {
			t.Errorf("New accepted settings with mode %04o", mode)
		} else {
			assertPolicyErr(t, err, fmt.Sprintf("New(mode %04o)", mode))
		}
	}

	// Group/other readable but not writable is allowed and tightened to 0600.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := New(path)
	if err != nil {
		t.Fatalf("New(0644) = %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("loaded file mode = %04o, want 0600 after load", perm)
	}
	if !p.Blocked("example.com") || !p.Paused() || p.UserAgent() != "UA/1" {
		t.Errorf("loaded state wrong: %+v", p.Snapshot())
	}
}

func TestNewRejectsMalformedSettings(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"truncated", `{"paused":`},
		{"garbage", `not json at all`},
		{"empty", ``},
		{"trailing-object", `{"paused":true} {"paused":false}`},
		{"trailing-token", `{"paused":true} extra`},
		{"invalid-pattern", `{"blocked_hosts":["bad host"]}`},
		{"star-pattern", `{"blocked_hosts":["*"]}`},
		{"too-long-pattern", fmt.Sprintf(`{"blocked_hosts":[%q]}`, strings.Repeat("a", 254))},
		{"newline-user-agent", `{"user_agent":"bad\nua"}`},
	}
	dir := t.TempDir()
	for _, tc := range cases {
		path := filepath.Join(dir, tc.name+".json")
		if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(path); err == nil {
			t.Errorf("%s: New accepted malformed settings %q", tc.name, tc.content)
		} else {
			assertPolicyErr(t, err, tc.name)
		}
	}

	// A directory as the settings path is also an error.
	if _, err := New(t.TempDir()); err == nil {
		t.Error("New accepted a directory as settings path")
	} else {
		assertPolicyErr(t, err, "directory path")
	}

	// Normalizes and dedupes patterns from a valid file, tolerates trailing whitespace.
	path := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(path, []byte("{\"blocked_hosts\":[\"*.Example.COM\",\"*.example.com\",\" Ads.Test \"],\"user_agent\":\"  UA/2  \",\"paused\":false}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := New(path)
	if err != nil {
		t.Fatalf("New(valid) = %v", err)
	}
	st := p.Snapshot()
	want := []string{"*.example.com", "ads.test"}
	if len(st.BlockedHosts) != len(want) || st.BlockedHosts[0] != want[0] || st.BlockedHosts[1] != want[1] {
		t.Errorf("normalized hosts = %v, want %v", st.BlockedHosts, want)
	}
	if st.UserAgent != "UA/2" || st.Paused {
		t.Errorf("normalized state = %+v", st)
	}
}

func TestFailedWriteLeavesStateUnchanged(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "settingsdir")
	path := filepath.Join(dir, "settings.json")

	p := mustNew(t, path)
	if err := p.SetPaused(true); err != nil {
		t.Fatalf("initial SetPaused = %v", err)
	}
	if err := p.SetUserAgent("KeepUA/1"); err != nil {
		t.Fatalf("initial SetUserAgent = %v", err)
	}
	if added, err := p.AddBlock("keep.example"); err != nil || !added {
		t.Fatalf("initial AddBlock = (%v, %v)", added, err)
	}
	before := p.Snapshot()

	// Replace the target file with a directory so the atomic rename must fail.
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove settings file: %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("mkdir at settings path: %v", err)
	}

	if err := p.SetPaused(false); err == nil {
		t.Error("SetPaused succeeded despite rename failure")
	} else {
		assertPolicyErr(t, err, "SetPaused")
	}
	if err := p.SetUserAgent("ChangedUA/2"); err == nil {
		t.Error("SetUserAgent succeeded despite rename failure")
	} else {
		assertPolicyErr(t, err, "SetUserAgent")
	}
	if added, err := p.AddBlock("new.example"); err == nil || added {
		t.Errorf("AddBlock = (%v, %v), want (false, error)", added, err)
	} else {
		assertPolicyErr(t, err, "AddBlock")
	}
	if removed, err := p.RemoveBlock("keep.example"); err == nil || removed {
		t.Errorf("RemoveBlock = (%v, %v), want (false, error)", removed, err)
	} else {
		assertPolicyErr(t, err, "RemoveBlock")
	}

	after := p.Snapshot()
	if after.Paused != before.Paused || after.UserAgent != before.UserAgent ||
		len(after.BlockedHosts) != len(before.BlockedHosts) || after.BlockedHosts[0] != before.BlockedHosts[0] {
		t.Errorf("state changed after failed writes: before=%+v after=%+v", before, after)
	}
	if !p.Paused() || p.UserAgent() != "KeepUA/1" || !p.Blocked("keep.example") || p.Blocked("new.example") {
		t.Error("readers disagree with unchanged state after failed writes")
	}

	// The failed atomic writes must not leave temp files behind.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".settings-") {
			t.Errorf("leftover temp file %q", e.Name())
		}
	}
}

func TestFailedWriteReadOnlyDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	p := mustNew(t, path)
	if added, err := p.AddBlock("before.example"); err != nil || !added {
		t.Fatalf("AddBlock = (%v, %v)", added, err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	if err := p.SetPaused(true); err == nil {
		t.Error("SetPaused succeeded in a read-only directory")
	} else {
		assertPolicyErr(t, err, "SetPaused(read-only dir)")
	}
	if p.Paused() {
		t.Error("state changed after failed write in read-only directory")
	}
	if st := p.Snapshot(); len(st.BlockedHosts) != 1 || st.BlockedHosts[0] != "before.example" {
		t.Errorf("hosts changed after failed write: %v", st.BlockedHosts)
	}
}

func TestNilPolicySafety(t *testing.T) {
	var p *Policy

	st := p.Snapshot()
	if st.BlockedHosts == nil || len(st.BlockedHosts) != 0 || st.UserAgent != "" || st.Paused {
		t.Errorf("nil Snapshot = %+v, want empty state with non-nil slice", st)
	}
	if p.Paused() {
		t.Error("nil Paused() = true")
	}
	if p.Blocked("example.com") || p.Blocked("") {
		t.Error("nil Blocked() = true")
	}
	if p.UserAgent() != "" {
		t.Error("nil UserAgent() != empty")
	}

	if err := p.SetPaused(true); err == nil {
		t.Error("nil SetPaused() = nil, want error")
	} else {
		assertPolicyErr(t, err, "nil SetPaused")
	}
	if err := p.SetUserAgent("UA/1"); err == nil {
		t.Error("nil SetUserAgent() = nil, want error")
	} else {
		assertPolicyErr(t, err, "nil SetUserAgent")
	}
	if added, err := p.AddBlock("example.com"); err == nil || added {
		t.Errorf("nil AddBlock() = (%v, %v), want (false, error)", added, err)
	} else {
		assertPolicyErr(t, err, "nil AddBlock")
	}
	if removed, err := p.RemoveBlock("example.com"); err == nil || removed {
		t.Errorf("nil RemoveBlock() = (%v, %v), want (false, error)", removed, err)
	} else {
		assertPolicyErr(t, err, "nil RemoveBlock")
	}
}

func TestConcurrentAccess(t *testing.T) {
	p := mustNew(t, "")
	const workers = 8
	const iterations = 40
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				pat := fmt.Sprintf("host-%d-%d.example", worker, i%5)
				if _, err := p.AddBlock(pat); err != nil {
					t.Errorf("concurrent AddBlock(%q): %v", pat, err)
				}
				_ = p.Blocked("sub." + pat)
				if _, err := p.RemoveBlock(pat); err != nil {
					t.Errorf("concurrent RemoveBlock(%q): %v", pat, err)
				}
				if err := p.SetPaused(i%2 == 0); err != nil {
					t.Errorf("concurrent SetPaused: %v", err)
				}
				if err := p.SetUserAgent(fmt.Sprintf("UA-%d-%d", worker, i)); err != nil {
					t.Errorf("concurrent SetUserAgent: %v", err)
				}
				st := p.Snapshot()
				_ = st.BlockedHosts
				_ = p.UserAgent()
				_ = p.Paused()
			}
		}(w)
	}
	wg.Wait()

	st := p.Snapshot()
	if st.BlockedHosts == nil {
		t.Error("Snapshot().BlockedHosts is nil after concurrent use")
	}
}

package telemetry

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is a mutex-guarded clock so tests can share it across goroutines.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *fakeClock) Set(t time.Time) {
	f.mu.Lock()
	f.now = t
	f.mu.Unlock()
}

func TestRingWrapAndNewestFirst(t *testing.T) {
	c := New(3)
	for i := 1; i <= 5; i++ {
		id := c.Record(Event{
			Kind:   "http",
			Method: "GET",
			Host:   "example.com",
			Path:   fmt.Sprintf("/p%d", i),
			Status: 200,
		})
		if id != uint64(i) {
			t.Fatalf("Record %d returned ID %d, want %d", i, id, i)
		}
	}

	got := c.Requests(Filter{})
	if len(got) != 3 {
		t.Fatalf("len(Requests) = %d, want 3", len(got))
	}
	wantPaths := []string{"/p5", "/p4", "/p3"}
	for i, want := range wantPaths {
		if got[i].Path != want {
			t.Errorf("Requests[%d].Path = %q, want %q", i, got[i].Path, want)
		}
		if got[i].ID != uint64(5-i) {
			t.Errorf("Requests[%d].ID = %d, want %d", i, got[i].ID, 5-i)
		}
	}
}

func TestClearEventsKeepsCountersAndIDs(t *testing.T) {
	base := time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(4, clk.Now)

	c.Record(Event{Kind: "http", Host: "a.example", BytesIn: 3, BytesOut: 4, Status: 200})
	c.Record(Event{Kind: "http", Host: "b.example", BytesIn: 5, BytesOut: 6, Status: 500})
	c.Record(Event{Kind: "http", Host: "a.example", Status: 403, Blocked: true})

	if removed := c.ClearEvents(); removed != 3 {
		t.Fatalf("ClearEvents = %d, want 3", removed)
	}
	if got := c.Requests(Filter{}); len(got) != 0 {
		t.Fatalf("Requests after clear = %d events, want 0", len(got))
	}
	if removed := c.ClearEvents(); removed != 0 {
		t.Fatalf("second ClearEvents = %d, want 0", removed)
	}

	st := c.Snapshot()
	if st.RequestsTotal != 3 {
		t.Errorf("RequestsTotal = %d, want 3", st.RequestsTotal)
	}
	if st.BytesIn != 8 || st.BytesOut != 10 {
		t.Errorf("bytes = (%d, %d), want (8, 10)", st.BytesIn, st.BytesOut)
	}
	if st.BlockedTotal != 1 {
		t.Errorf("BlockedTotal = %d, want 1", st.BlockedTotal)
	}
	if st.ErrorsTotal != 1 {
		t.Errorf("ErrorsTotal = %d, want 1", st.ErrorsTotal)
	}
	if st.RequestsPerMin != 3 {
		t.Errorf("RequestsPerMin = %d, want 3 (clearing the log does not reset the rate)", st.RequestsPerMin)
	}
	if len(st.TopHosts) != 2 {
		t.Errorf("len(TopHosts) = %d, want 2", len(st.TopHosts))
	}

	id := c.Record(Event{Kind: "http", Host: "c.example", Path: "/after-clear", Status: 200})
	if id != 4 {
		t.Fatalf("Record after ClearEvents = %d, want 4", id)
	}
	if got := c.Requests(Filter{}); len(got) != 1 || got[0].ID != 4 {
		t.Fatalf("Requests after re-record = %+v, want single ID 4", got)
	}
}

func TestRingWrapsAfterClear(t *testing.T) {
	c := New(3)
	c.Record(Event{Kind: "http", Host: "h", Status: 200})
	c.Record(Event{Kind: "http", Host: "h", Status: 200})
	c.ClearEvents()
	for i := 0; i < 4; i++ {
		c.Record(Event{Kind: "http", Host: "h", Path: fmt.Sprintf("/r%d", i), Status: 200})
	}
	got := c.Requests(Filter{})
	if len(got) != 3 {
		t.Fatalf("len(Requests) = %d, want 3", len(got))
	}
	wantIDs := []uint64{6, 5, 4}
	for i, want := range wantIDs {
		if got[i].ID != want {
			t.Errorf("Requests[%d].ID = %d, want %d", i, got[i].ID, want)
		}
	}
	if got[0].Path != "/r3" || got[2].Path != "/r1" {
		t.Errorf("paths = %q..%q, want /r3../r1", got[0].Path, got[2].Path)
	}
}

func TestRequestsFilters(t *testing.T) {
	c := New(64)
	events := []Event{
		{Kind: "http", Method: "GET", Host: "Example.COM", Path: "/a", Status: 200},
		{Kind: "http", Method: "POST", Host: "api.example.com", Path: "/b", Status: 204},
		{Kind: "http", Method: "GET", Host: "other.net", Path: "/c", Status: 301},
		{Kind: "connect", Method: "CONNECT", Host: "tls.example.org", Path: "", Status: 200},
		{Kind: "http", Method: "GET", Host: "other.net", Path: "/d", Status: 404},
		{Kind: "http", Method: "GET", Host: "api.example.com", Path: "/e", Status: 403, Blocked: true},
		{Kind: "http", Method: "GET", Host: "broken.example.com", Path: "/f", Status: 502},
		{Kind: "connect", Method: "CONNECT", Host: "blocked.example.net", Path: "", Status: 403, Blocked: true},
	}
	for i, ev := range events {
		if id := c.Record(ev); id != uint64(i+1) {
			t.Fatalf("Record(%d) ID = %d, want %d", i, id, i+1)
		}
	}

	tests := []struct {
		name   string
		filter Filter
		want   []uint64 // expected IDs, newest first
	}{
		{
			name:   "no filter",
			filter: Filter{},
			want:   []uint64{8, 7, 6, 5, 4, 3, 2, 1},
		},
		{
			name:   "host substring case-insensitive",
			filter: Filter{Host: "EXAMPLE"},
			want:   []uint64{8, 7, 6, 4, 2, 1},
		},
		{
			name:   "host match case-insensitive",
			filter: Filter{Host: "example.com"},
			want:   []uint64{7, 6, 2, 1},
		},
		{
			name:   "host no match",
			filter: Filter{Host: "missing.invalid"},
			want:   []uint64{},
		},
		{
			name:   "kind http",
			filter: Filter{Kind: "http"},
			want:   []uint64{7, 6, 5, 3, 2, 1},
		},
		{
			name:   "kind connect",
			filter: Filter{Kind: "connect"},
			want:   []uint64{8, 4},
		},
		{
			name:   "status 2xx",
			filter: Filter{Status: "2xx"},
			want:   []uint64{4, 2, 1},
		},
		{
			name:   "status 3xx",
			filter: Filter{Status: "3xx"},
			want:   []uint64{3},
		},
		{
			name:   "status 4xx",
			filter: Filter{Status: "4xx"},
			want:   []uint64{8, 6, 5},
		},
		{
			name:   "status 5xx",
			filter: Filter{Status: "5xx"},
			want:   []uint64{7},
		},
		{
			name:   "status blocked",
			filter: Filter{Status: "blocked"},
			want:   []uint64{8, 6},
		},
		{
			name:   "unknown status matches nothing",
			filter: Filter{Status: "1xx"},
			want:   []uint64{},
		},
		{
			name:   "host and status",
			filter: Filter{Host: "api", Status: "4xx"},
			want:   []uint64{6},
		},
		{
			name:   "kind and status",
			filter: Filter{Kind: "connect", Status: "blocked"},
			want:   []uint64{8},
		},
		{
			name:   "host and kind",
			filter: Filter{Host: ".NET", Kind: "http"},
			want:   []uint64{5, 3},
		},
		{
			name:   "limit two",
			filter: Filter{Limit: 2},
			want:   []uint64{8, 7},
		},
		{
			name:   "limit two filtered",
			filter: Filter{Limit: 2, Kind: "http"},
			want:   []uint64{7, 6},
		},
		{
			name:   "negative limit uses default",
			filter: Filter{Limit: -3},
			want:   []uint64{8, 7, 6, 5, 4, 3, 2, 1},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := c.Requests(tt.filter)
			if got == nil {
				t.Fatal("Requests returned nil slice")
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d events (IDs %v), want %d (IDs %v)", len(got), idsOf(got), len(tt.want), tt.want)
			}
			for i, wantID := range tt.want {
				if got[i].ID != wantID {
					t.Fatalf("event %d ID = %d, want %d (all IDs %v)", i, got[i].ID, wantID, idsOf(got))
				}
			}
			for i := 1; i < len(got); i++ {
				if got[i-1].ID <= got[i].ID {
					t.Fatalf("not newest-first: IDs %v", idsOf(got))
				}
			}
		})
	}
}

func TestRequestsLimitClamp(t *testing.T) {
	c := New(1200)
	const total = 1100
	for i := 0; i < total; i++ {
		c.Record(Event{Kind: "http", Method: "GET", Host: "example.com", Path: "/p", Status: 200})
	}

	tests := []struct {
		name  string
		limit int
		want  int
	}{
		{"zero uses default", 0, defaultLimit},
		{"negative uses default", -1, defaultLimit},
		{"at default", defaultLimit, defaultLimit},
		{"over max is clamped", 5000, maxLimit},
		{"at max", maxLimit, maxLimit},
		{"mid range", 37, 37},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := c.Requests(Filter{Limit: tt.limit})
			if len(got) != tt.want {
				t.Fatalf("len = %d, want %d", len(got), tt.want)
			}
			if got[0].ID != total {
				t.Errorf("newest ID = %d, want %d", got[0].ID, total)
			}
			wantOldest := uint64(total - tt.want + 1)
			if got[len(got)-1].ID != wantOldest {
				t.Errorf("oldest ID = %d, want %d", got[len(got)-1].ID, wantOldest)
			}
		})
	}
}

func TestNewCapacityDefaults(t *testing.T) {
	for _, capacity := range []int{0, -5} {
		t.Run(fmt.Sprintf("capacity=%d", capacity), func(t *testing.T) {
			c := New(capacity)
			const total = 1005
			for i := 0; i < total; i++ {
				c.Record(Event{Kind: "http", Host: "h", Path: "/", Status: 200})
			}
			got := c.Requests(Filter{Limit: maxLimit})
			if len(got) != defaultCapacity {
				t.Fatalf("len = %d, want %d (default capacity)", len(got), defaultCapacity)
			}
			if got[0].ID != total {
				t.Errorf("newest ID = %d, want %d", got[0].ID, total)
			}
			if want := uint64(total - defaultCapacity + 1); got[len(got)-1].ID != want {
				t.Errorf("oldest ID = %d, want %d", got[len(got)-1].ID, want)
			}
		})
	}
}

func TestNewWithClockNilClockUsesRealTime(t *testing.T) {
	before := time.Now()
	c := NewWithClock(4, nil)
	if id := c.Record(Event{Kind: "http", Host: "h", Path: "/", Status: 200}); id != 1 {
		t.Fatalf("Record ID = %d, want 1", id)
	}
	got := c.Requests(Filter{})
	if len(got) != 1 {
		t.Fatalf("len(Requests) = %d, want 1", len(got))
	}
	after := time.Now()
	if got[0].Time.Before(before) || got[0].Time.After(after) {
		t.Fatalf("Time = %v, want within [%v, %v]", got[0].Time, before, after)
	}
	st := c.Snapshot()
	if st.StartedAt.Before(before) || st.StartedAt.After(after) {
		t.Fatalf("StartedAt = %v, want within [%v, %v]", st.StartedAt, before, after)
	}
	if st.UptimeS < 0 {
		t.Fatalf("UptimeS = %d, want >= 0", st.UptimeS)
	}
}

func TestRecordAssignsIDAndTime(t *testing.T) {
	base := time.Date(2026, time.July, 8, 9, 10, 11, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(8, clk.Now)

	if id := c.Record(Event{Kind: "http", Host: "h", Status: 200}); id != 1 {
		t.Fatalf("first ID = %d, want 1", id)
	}
	got := c.Requests(Filter{})
	if len(got) != 1 || !got[0].Time.Equal(base) {
		t.Fatalf("zero Time not stamped from clock: %+v", got)
	}

	explicit := base.Add(-2 * time.Hour)
	if id := c.Record(Event{Time: explicit, Kind: "http", Host: "h", Status: 200}); id != 2 {
		t.Fatalf("second ID = %d, want 2", id)
	}
	got = c.Requests(Filter{})
	if len(got) != 2 || !got[0].Time.Equal(explicit) {
		t.Fatalf("explicit Time was overwritten: %+v", got)
	}
	// The old explicit event falls outside the 60s window; the fresh one stays.
	if st := c.Snapshot(); st.RequestsPerMin != 1 {
		t.Fatalf("RequestsPerMin = %d, want 1", st.RequestsPerMin)
	}
}

func TestSnapshotCountersAndTopHosts(t *testing.T) {
	base := time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(16, clk.Now)

	records := []Event{
		{Kind: "http", Host: "b.example", BytesIn: 10, BytesOut: 20, Status: 200},
		{Kind: "http", Host: "a.example", BytesIn: 5, BytesOut: 7, Status: 500},
		{Kind: "http", Host: "b.example", BytesIn: 1, BytesOut: 2, Status: 404, Blocked: true},
		{Kind: "http", Host: "c.example", BytesIn: 100, BytesOut: 200, Status: 200},
		{Kind: "http", Host: "a.example", BytesIn: 3, BytesOut: 4, Status: 200},
		{Kind: "http", Host: "d.example", Status: 502},
		{Kind: "http", Host: "", Status: 400},
	}
	for _, ev := range records {
		c.Record(ev)
	}

	st := c.Snapshot()
	if !st.StartedAt.Equal(base) {
		t.Errorf("StartedAt = %v, want %v", st.StartedAt, base)
	}
	if st.UptimeS != 0 {
		t.Errorf("UptimeS = %d, want 0", st.UptimeS)
	}
	if st.RequestsTotal != 7 {
		t.Errorf("RequestsTotal = %d, want 7", st.RequestsTotal)
	}
	if st.RequestsPerMin != 7 {
		t.Errorf("RequestsPerMin = %d, want 7", st.RequestsPerMin)
	}
	if st.BytesIn != 119 {
		t.Errorf("BytesIn = %d, want 119", st.BytesIn)
	}
	if st.BytesOut != 233 {
		t.Errorf("BytesOut = %d, want 233", st.BytesOut)
	}
	if st.BlockedTotal != 1 {
		t.Errorf("BlockedTotal = %d, want 1", st.BlockedTotal)
	}
	if st.ErrorsTotal != 2 {
		t.Errorf("ErrorsTotal = %d, want 2", st.ErrorsTotal)
	}
	if st.Inflight != 0 {
		t.Errorf("Inflight = %d, want 0", st.Inflight)
	}
	if st.TunnelsActive != 0 || st.TunnelsTotal != 0 {
		t.Errorf("tunnels = (%d active, %d total), want (0, 0)", st.TunnelsActive, st.TunnelsTotal)
	}
	wantTop := []HostCount{
		{Host: "a.example", Count: 2},
		{Host: "b.example", Count: 2},
		{Host: "c.example", Count: 1},
		{Host: "d.example", Count: 1},
	}
	if !reflect.DeepEqual(st.TopHosts, wantTop) {
		t.Errorf("TopHosts = %+v, want %+v", st.TopHosts, wantTop)
	}

	clk.Advance(125*time.Second + 900*time.Millisecond)
	if got := c.Snapshot().UptimeS; got != 125 {
		t.Errorf("UptimeS = %d, want 125 (whole seconds)", got)
	}
	clk.Advance(100 * time.Millisecond)
	if got := c.Snapshot().UptimeS; got != 126 {
		t.Errorf("UptimeS = %d, want 126", got)
	}

	clk.Set(base.Add(-10 * time.Second))
	if got := c.Snapshot().UptimeS; got != 0 {
		t.Errorf("UptimeS with backwards clock = %d, want 0", got)
	}
}

func TestTopHostsCappedAtEight(t *testing.T) {
	c := New(64)
	for i := 1; i <= 10; i++ {
		host := fmt.Sprintf("h%02d.example", i)
		for n := 0; n < i; n++ {
			c.Record(Event{Kind: "http", Host: host, Status: 200})
		}
	}

	top := c.Snapshot().TopHosts
	if len(top) != maxTopHosts {
		t.Fatalf("len(TopHosts) = %d, want %d", len(top), maxTopHosts)
	}
	for i, wantCount := range []int64{10, 9, 8, 7, 6, 5, 4, 3} {
		if top[i].Count != wantCount {
			t.Errorf("TopHosts[%d].Count = %d, want %d", i, top[i].Count, wantCount)
		}
		if wantHost := fmt.Sprintf("h%02d.example", 10-i); top[i].Host != wantHost {
			t.Errorf("TopHosts[%d].Host = %q, want %q", i, top[i].Host, wantHost)
		}
	}
}

func TestEmptySlicesAreNotNil(t *testing.T) {
	c := New(4)
	if got := c.Requests(Filter{}); got == nil {
		t.Error("Requests on empty collector returned nil")
	}
	if got := c.Requests(Filter{Status: "blocked"}); got == nil {
		t.Error("Requests with no match returned nil")
	}
	if got := c.Tunnels(); got == nil {
		t.Error("Tunnels on empty collector returned nil")
	}

	st := c.Snapshot()
	if st.TopHosts == nil || len(st.TopHosts) != 0 {
		t.Fatalf("TopHosts = %#v, want empty non-nil slice", st.TopHosts)
	}

	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal Stats: %v", err)
	}
	if !strings.Contains(string(raw), `"top_hosts":[]`) {
		t.Errorf("Stats JSON = %s, want top_hosts:[]", raw)
	}
	raw, err = json.Marshal(c.Tunnels())
	if err != nil || string(raw) != "[]" {
		t.Errorf("Tunnels JSON = %s (err %v), want []", raw, err)
	}
	raw, err = json.Marshal(c.Requests(Filter{}))
	if err != nil || string(raw) != "[]" {
		t.Errorf("Requests JSON = %s (err %v), want []", raw, err)
	}
}

func TestRequestsPerMinWithFakeClock(t *testing.T) {
	base := time.Date(2026, time.April, 5, 6, 7, 8, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(32, clk.Now)

	for i := 0; i < 3; i++ {
		c.Record(Event{Kind: "http", Host: "h", Path: "/", Status: 200})
	}
	if got := c.Snapshot().RequestsPerMin; got != 3 {
		t.Fatalf("RequestsPerMin = %d, want 3", got)
	}

	clk.Advance(30 * time.Second)
	for i := 0; i < 2; i++ {
		c.Record(Event{Kind: "http", Host: "h", Path: "/", Status: 200})
	}
	if got := c.Snapshot().RequestsPerMin; got != 5 {
		t.Fatalf("RequestsPerMin = %d, want 5", got)
	}

	clk.Advance(31 * time.Second) // first batch is now 61s old
	if got := c.Snapshot().RequestsPerMin; got != 2 {
		t.Fatalf("RequestsPerMin = %d, want 2 after 61s", got)
	}

	clk.Advance(30 * time.Second) // second batch is now 61s old
	if got := c.Snapshot().RequestsPerMin; got != 0 {
		t.Fatalf("RequestsPerMin = %d, want 0 after 91s", got)
	}
}

func TestInflight(t *testing.T) {
	c := New(4)
	c.IncInflight()
	c.IncInflight()
	if got := c.Snapshot().Inflight; got != 2 {
		t.Fatalf("Inflight = %d, want 2", got)
	}
	c.DecInflight()
	if got := c.Snapshot().Inflight; got != 1 {
		t.Fatalf("Inflight = %d, want 1", got)
	}
	c.DecInflight()
	c.DecInflight() // must clamp at zero, never negative
	if got := c.Snapshot().Inflight; got != 0 {
		t.Fatalf("Inflight = %d, want 0", got)
	}
}

func TestSubscribeReceiveAndCancel(t *testing.T) {
	c := New(8)
	ch, cancel := c.Subscribe()
	if cap(ch) != subscriberBuffer {
		t.Fatalf("cap(ch) = %d, want %d", cap(ch), subscriberBuffer)
	}

	id := c.Record(Event{Kind: "http", Method: "GET", Host: "example.com", Path: "/x", Status: 200})
	select {
	case ev := <-ch:
		if ev.ID != id || ev.Host != "example.com" || ev.Path != "/x" {
			t.Fatalf("received %+v, want ID %d /x", ev, id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("subscriber received no event")
	}

	cancel()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("channel delivered an event after cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("channel not closed by cancel")
	}

	cancel() // idempotent: must not panic or double-close
	if next := c.Record(Event{Kind: "http", Host: "h", Status: 200}); next != id+1 {
		t.Fatalf("Record after cancel = %d, want %d", next, id+1)
	}
}

func TestSubscribeFanOutAndCancel(t *testing.T) {
	c := New(8)
	ch1, cancel1 := c.Subscribe()
	ch2, cancel2 := c.Subscribe()
	defer cancel1()
	defer cancel2()

	if id := c.Record(Event{Kind: "http", Method: "GET", Host: "example.com", Path: "/fan", Status: 200}); id != 1 {
		t.Fatalf("Record ID = %d, want 1", id)
	}
	for i, ch := range []<-chan Event{ch1, ch2} {
		select {
		case ev := <-ch:
			if ev.ID != 1 || ev.Path != "/fan" {
				t.Fatalf("subscriber %d got %+v", i, ev)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("subscriber %d received nothing", i)
		}
	}

	cancel1()
	c.Record(Event{Kind: "http", Host: "example.com", Path: "/after", Status: 200})

	select {
	case ev := <-ch2:
		if ev.ID != 2 || ev.Path != "/after" {
			t.Fatalf("surviving subscriber got %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("surviving subscriber received nothing")
	}
	select {
	case _, ok := <-ch1:
		if ok {
			t.Fatal("cancelled subscriber still received an event")
		}
	default:
		t.Fatal("cancelled subscriber channel is still open")
	}
}

func TestSlowSubscriberNeverBlocksRecord(t *testing.T) {
	c := New(512)
	slow, cancel := c.Subscribe()

	const total = 400 // > subscriberBuffer
	done := make(chan struct{})
	go func() {
		for i := 0; i < total; i++ {
			c.Record(Event{Kind: "http", Host: "h", Path: "/", Status: 200})
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Record blocked on a slow subscriber")
	}

	if got := len(slow); got != subscriberBuffer {
		t.Fatalf("buffered = %d, want %d", got, subscriberBuffer)
	}

	// Cancelling closes the channel; whatever was buffered can still be read.
	cancel()
	count := 0
	for range slow {
		count++
	}
	if count != subscriberBuffer {
		t.Fatalf("drained %d events, want %d", count, subscriberBuffer)
	}
}

func TestTunnelLifecycle(t *testing.T) {
	base := time.Date(2026, time.May, 6, 7, 8, 9, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(8, clk.Now)

	if got := c.Tunnels(); got == nil || len(got) != 0 {
		t.Fatalf("Tunnels before any open = %#v, want empty non-nil", got)
	}

	t1 := c.TunnelOpen("one.example", "443")
	if t1 == nil || t1.ID != 1 {
		t.Fatalf("first tunnel = %+v, want ID 1", t1)
	}
	t2 := c.TunnelOpen("two.example", "8443")
	if t2.ID != 2 {
		t.Fatalf("second tunnel ID = %d, want 2", t2.ID)
	}
	clk.Advance(time.Second)
	t3 := c.TunnelOpen("three.example", "443")
	if t3.ID != 3 {
		t.Fatalf("third tunnel ID = %d, want 3", t3.ID)
	}

	t1.AddUp(100)
	t1.AddDown(200)
	t1.AddUp(1)
	if up, down := t1.Bytes(); up != 101 || down != 200 {
		t.Fatalf("t1 bytes = (%d, %d), want (101, 200)", up, down)
	}
	t2.AddDown(5)
	t3.AddUp(7)

	st := c.Snapshot()
	if st.TunnelsActive != 3 || st.TunnelsTotal != 3 {
		t.Fatalf("tunnels = (%d active, %d total), want (3, 3)", st.TunnelsActive, st.TunnelsTotal)
	}

	want := []TunnelView{
		{ID: 1, Host: "one.example", Port: "443", StartedAt: base, BytesUp: 101, BytesDown: 200},
		{ID: 2, Host: "two.example", Port: "8443", StartedAt: base, BytesDown: 5},
		{ID: 3, Host: "three.example", Port: "443", StartedAt: base.Add(time.Second), BytesUp: 7},
	}
	views := c.Tunnels()
	if len(views) != len(want) {
		t.Fatalf("len(Tunnels) = %d, want %d", len(views), len(want))
	}
	for i := range want {
		assertTunnelView(t, views[i], want[i])
	}

	c.TunnelClose(t1.ID)
	c.TunnelClose(t1.ID)  // idempotent
	c.TunnelClose(999999) // unknown ID is a no-op
	st = c.Snapshot()
	if st.TunnelsActive != 2 || st.TunnelsTotal != 3 {
		t.Fatalf("after close = (%d active, %d total), want (2, 3)", st.TunnelsActive, st.TunnelsTotal)
	}
	views = c.Tunnels()
	if len(views) != 2 || views[0].ID != 2 || views[1].ID != 3 {
		t.Fatalf("active IDs after close = %v, want [2 3]", tunnelIDs(views))
	}

	c.TunnelClose(t2.ID)
	c.TunnelClose(t3.ID)
	if views := c.Tunnels(); views == nil || len(views) != 0 {
		t.Fatalf("Tunnels after closing all = %#v, want empty non-nil", views)
	}
	if st := c.Snapshot(); st.TunnelsActive != 0 || st.TunnelsTotal != 3 {
		t.Fatalf("final tunnels = (%d active, %d total), want (0, 3)", st.TunnelsActive, st.TunnelsTotal)
	}
}

func TestTunnelsSortedByStartThenID(t *testing.T) {
	base := time.Date(2026, time.May, 6, 7, 8, 9, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(8, clk.Now)

	// Same start time: ID breaks the tie. Open three, close the first, reopen.
	first := c.TunnelOpen("a.example", "443")
	second := c.TunnelOpen("b.example", "443")
	clk.Advance(time.Second)
	third := c.TunnelOpen("c.example", "443")
	c.TunnelClose(first.ID)
	fourth := c.TunnelOpen("d.example", "443") // later start than all

	views := c.Tunnels()
	wantIDs := []uint64{second.ID, third.ID, fourth.ID}
	if got := tunnelIDs(views); !reflect.DeepEqual(got, wantIDs) {
		t.Fatalf("IDs = %v, want %v", got, wantIDs)
	}
	if views[2].Host != "d.example" {
		t.Errorf("last host = %q, want d.example", views[2].Host)
	}
}

func TestNilTunnelSafety(t *testing.T) {
	var tun *Tunnel
	tun.AddUp(10)
	tun.AddDown(20)
	if up, down := tun.Bytes(); up != 0 || down != 0 {
		t.Fatalf("nil tunnel Bytes = (%d, %d), want (0, 0)", up, down)
	}
}

func TestNilCollectorSafety(t *testing.T) {
	var c *Collector

	if id := c.Record(Event{Kind: "http", Host: "h", Status: 200}); id != 0 {
		t.Errorf("nil Record = %d, want 0", id)
	}
	if n := c.ClearEvents(); n != 0 {
		t.Errorf("nil ClearEvents = %d, want 0", n)
	}
	if got := c.Requests(Filter{}); got == nil || len(got) != 0 {
		t.Errorf("nil Requests = %#v, want empty non-nil slice", got)
	}
	c.IncInflight()
	c.DecInflight()
	if got := c.TunnelOpen("h", "443"); got != nil {
		t.Errorf("nil TunnelOpen = %v, want nil", got)
	}
	c.TunnelClose(1)
	if got := c.Tunnels(); got != nil {
		t.Errorf("nil Tunnels = %#v, want nil", got)
	}

	st := c.Snapshot()
	if !st.StartedAt.IsZero() {
		t.Errorf("nil StartedAt = %v, want zero", st.StartedAt)
	}
	if st.UptimeS != 0 || st.RequestsTotal != 0 || st.RequestsPerMin != 0 ||
		st.BytesIn != 0 || st.BytesOut != 0 || st.BlockedTotal != 0 ||
		st.ErrorsTotal != 0 || st.Inflight != 0 || st.TunnelsActive != 0 ||
		st.TunnelsTotal != 0 {
		t.Errorf("nil Snapshot = %+v, want zero counters", st)
	}
	if st.TopHosts == nil || len(st.TopHosts) != 0 {
		t.Errorf("nil TopHosts = %#v, want empty non-nil slice", st.TopHosts)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal nil-collector Stats: %v", err)
	}
	if !strings.Contains(string(raw), `"top_hosts":[]`) {
		t.Errorf("nil-collector Stats JSON = %s, want top_hosts:[]", raw)
	}
}

func TestJSONKeys(t *testing.T) {
	tm := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	eventKeys := []string{"id", "time", "kind", "method", "host", "path", "status", "duration_ms", "bytes_in", "bytes_out"}

	tests := []struct {
		name string
		val  any
		want []string
	}{
		{
			name: "event",
			val: Event{
				ID: 1, Time: tm, Kind: "http", Method: "GET", Host: "example.com",
				Path: "/p", Status: 200, DurationMs: 12, BytesIn: 3, BytesOut: 4,
			},
			want: eventKeys,
		},
		{
			name: "blocked event adds blocked",
			val:  Event{Blocked: true},
			want: append(append([]string{}, eventKeys...), "blocked"),
		},
		{
			name: "host count",
			val:  HostCount{Host: "h", Count: 2},
			want: []string{"host", "count"},
		},
		{
			name: "stats",
			val:  Stats{TopHosts: []HostCount{}},
			want: []string{
				"started_at", "uptime_s", "requests_total", "requests_per_min",
				"bytes_in", "bytes_out", "blocked_total", "errors_total",
				"inflight", "tunnels_active", "tunnels_total", "top_hosts",
			},
		},
		{
			name: "tunnel view",
			val:  TunnelView{},
			want: []string{"id", "host", "port", "started_at", "bytes_up", "bytes_down"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := jsonKeys(t, tt.val)
			if len(keys) != len(tt.want) {
				t.Fatalf("keys = %v, want %v", keys, tt.want)
			}
			for _, k := range tt.want {
				if !keys[k] {
					t.Fatalf("missing key %q (got %v)", k, keys)
				}
			}
		})
	}
}

func TestConcurrentAccess(t *testing.T) {
	fixed := time.Date(2026, time.February, 3, 4, 5, 6, 0, time.UTC)
	c := NewWithClock(64, func() time.Time { return fixed })

	const (
		recorders      = 4
		perRecorder    = 300
		readers        = 2
		readerRuns     = 200
		tunnelRuns     = 100
		subscriberRuns = 50
		clearRuns      = 40
	)

	var wg sync.WaitGroup

	for r := 0; r < recorders; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perRecorder; i++ {
				c.Record(Event{
					Kind: "http", Method: "GET", Host: "h.example", Path: "/p",
					Status: 200, BytesIn: 1, BytesOut: 2,
				})
				if i%10 == 0 {
					c.IncInflight()
					c.DecInflight()
				}
			}
		}()
	}

	for r := 0; r < readers; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < readerRuns; i++ {
				_ = c.Requests(Filter{Limit: 25, Host: "H"})
				_ = c.Snapshot()
				_ = c.Tunnels()
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < tunnelRuns; i++ {
			tw := c.TunnelOpen("t.example", "443")
			if tw == nil {
				t.Errorf("TunnelOpen returned nil")
				return
			}
			tw.AddUp(10)
			tw.AddDown(20)
			_, _ = tw.Bytes()
			_ = c.Tunnels()
			c.TunnelClose(tw.ID)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < subscriberRuns; i++ {
			ch, cancel := c.Subscribe()
			c.Record(Event{Kind: "connect", Method: "CONNECT", Host: "s.example", Status: 200})
			select {
			case <-ch:
			default:
			}
			cancel()
			cancel()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < clearRuns; i++ {
			c.ClearEvents()
		}
	}()

	wg.Wait()

	wantTotal := int64(recorders*perRecorder + subscriberRuns)
	st := c.Snapshot()
	if st.RequestsTotal != wantTotal {
		t.Errorf("RequestsTotal = %d, want %d", st.RequestsTotal, wantTotal)
	}
	if st.RequestsPerMin != int(wantTotal) {
		t.Errorf("RequestsPerMin = %d, want %d", st.RequestsPerMin, wantTotal)
	}
	if st.TunnelsTotal != tunnelRuns {
		t.Errorf("TunnelsTotal = %d, want %d", st.TunnelsTotal, tunnelRuns)
	}
	if st.TunnelsActive != 0 {
		t.Errorf("TunnelsActive = %d, want 0", st.TunnelsActive)
	}
	if st.Inflight != 0 {
		t.Errorf("Inflight = %d, want 0", st.Inflight)
	}
	if st.BytesIn != recorders*perRecorder {
		t.Errorf("BytesIn = %d, want %d", st.BytesIn, recorders*perRecorder)
	}
	if st.BytesOut != 2*recorders*perRecorder {
		t.Errorf("BytesOut = %d, want %d", st.BytesOut, 2*recorders*perRecorder)
	}
}

func TestFinalizeEventUpdatesTunnelRowInPlace(t *testing.T) {
	base := time.Date(2026, time.May, 6, 7, 8, 9, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(16, clk.Now)
	ch, cancel := c.Subscribe()
	defer cancel()

	tw := c.TunnelOpen("video.example", "443")
	open := Event{Kind: "connect", Method: "CONNECT", Host: "video.example", Status: 200, TunnelID: tw.ID, Time: base}
	open.ID = c.Record(open)
	if open.ID == 0 {
		t.Fatal("open event ID = 0")
	}
	if first := <-ch; first.ID != open.ID || first.BytesOut != 0 || first.TunnelID != tw.ID {
		t.Fatalf("open broadcast = %+v, want id %d with zero bytes and tunnel_id %d", first, open.ID, tw.ID)
	}

	final := open
	final.BytesIn, final.BytesOut, final.DurationMs = 120, 9000, 4000
	got := c.FinalizeEvent(final)
	if got.ID != open.ID {
		t.Fatalf("finalized ID = %d, want %d (same row)", got.ID, open.ID)
	}
	update := <-ch
	if update.ID != open.ID || update.BytesOut != 9000 || update.DurationMs != 4000 {
		t.Errorf("final broadcast = %+v, want same id %d with final bytes/duration", update, open.ID)
	}
	c.TunnelClose(tw.ID)

	events := c.Requests(Filter{Kind: "connect"})
	if len(events) != 1 {
		t.Fatalf("connect events = %d, want 1 (no duplicate on close)", len(events))
	}
	if ev := events[0]; ev.ID != open.ID || ev.BytesIn != 120 || ev.BytesOut != 9000 || ev.DurationMs != 4000 || ev.TunnelID != tw.ID {
		t.Errorf("finalized row = %+v, want id %d bytes 120/9000 dur 4000", ev, open.ID)
	}
	st := c.Snapshot()
	if st.RequestsTotal != 1 || st.BytesIn != 120 || st.BytesOut != 9000 {
		t.Errorf("stats after finalize = total %d bytes %d/%d, want 1 and 120/9000", st.RequestsTotal, st.BytesIn, st.BytesOut)
	}
}

func TestRequestsOverlaysLiveTunnelBytes(t *testing.T) {
	base := time.Date(2026, time.May, 6, 7, 8, 9, 0, time.UTC)
	clk := newFakeClock(base)
	c := NewWithClock(16, clk.Now)

	tw := c.TunnelOpen("video.example", "443")
	ev := Event{Kind: "connect", Method: "CONNECT", Host: "video.example", Status: 200, TunnelID: tw.ID}
	ev.ID = c.Record(ev)
	tw.AddUp(50)
	tw.AddDown(4096)
	clk.Advance(2 * time.Second)

	got := c.Requests(Filter{Kind: "connect"})
	if len(got) != 1 {
		t.Fatalf("connect events = %d, want 1", len(got))
	}
	if got[0].BytesIn != 50 || got[0].BytesOut != 4096 || got[0].DurationMs != 2000 {
		t.Errorf("live row = %+v, want bytes 50/4096 and duration 2000ms", got[0])
	}
	if got[0].TunnelID != tw.ID {
		t.Errorf("live row tunnel_id = %d, want %d", got[0].TunnelID, tw.ID)
	}

	// Once finalized the row keeps the final bytes after the tunnel is gone.
	final := got[0]
	final.BytesIn, final.BytesOut, final.DurationMs = 50, 4096, 2000
	if f := c.FinalizeEvent(final); f.ID != ev.ID {
		t.Fatalf("finalized ID = %d, want %d", f.ID, ev.ID)
	}
	c.TunnelClose(tw.ID)
	got = c.Requests(Filter{Kind: "connect"})
	if len(got) != 1 || got[0].BytesOut != 4096 || got[0].DurationMs != 2000 {
		t.Errorf("after close = %+v, want finalized row kept", got)
	}
}

func TestFinalizeEventAfterRingEvictionRecordsFresh(t *testing.T) {
	base := time.Date(2026, time.May, 6, 7, 8, 9, 0, time.UTC)
	c := NewWithClock(1, func() time.Time { return base })

	tw := c.TunnelOpen("video.example", "443")
	open := Event{Kind: "connect", Method: "CONNECT", Host: "video.example", Status: 200, TunnelID: tw.ID}
	open.ID = c.Record(open)
	// Capacity-1 ring: the next event evicts the open row while the tunnel lives.
	c.Record(Event{Kind: "http", Method: "GET", Host: "other.example", Path: "/", Status: 200})

	final := open
	final.BytesIn, final.BytesOut, final.DurationMs = 10, 20, 30
	got := c.FinalizeEvent(final)
	if got.ID == 0 || got.ID == open.ID {
		t.Fatalf("fresh ID = %d (old %d), want a new non-zero id", got.ID, open.ID)
	}
	c.TunnelClose(tw.ID)
	connect := c.Requests(Filter{Kind: "connect"})
	if len(connect) != 1 || connect[0].ID != got.ID || connect[0].BytesOut != 20 {
		t.Fatalf("connect rows = %+v, want the fresh finalized row", connect)
	}
}

func TestNilCollectorFinalizeEvent(t *testing.T) {
	var c *Collector
	in := Event{ID: 7, Kind: "connect", Host: "h.example", BytesOut: 5}
	if got := c.FinalizeEvent(in); got.ID != 7 || got.BytesOut != 5 {
		t.Errorf("nil FinalizeEvent = %+v, want unchanged", got)
	}
}

func TestSnapshotCountsLiveTunnelBytes(t *testing.T) {
	c := New(8)
	tw := c.TunnelOpen("video.example", "443")
	tw.AddUp(100)
	tw.AddDown(200)

	// An open tunnel's live bytes show up in the headline totals immediately.
	st := c.Snapshot()
	if st.BytesIn != 100 || st.BytesOut != 200 {
		t.Fatalf("live snapshot bytes = %d/%d, want 100/200", st.BytesIn, st.BytesOut)
	}

	// Once finalized and closed, the totals stay the same (no double count).
	c.Record(Event{Kind: "connect", Host: "video.example", Status: 200, BytesIn: 100, BytesOut: 200})
	c.TunnelClose(tw.ID)
	st = c.Snapshot()
	if st.BytesIn != 100 || st.BytesOut != 200 || st.TunnelsActive != 0 {
		t.Errorf("final snapshot = bytes %d/%d active %d, want 100/200 active 0", st.BytesIn, st.BytesOut, st.TunnelsActive)
	}
}

func idsOf(events []Event) []uint64 {
	ids := make([]uint64, len(events))
	for i, ev := range events {
		ids[i] = ev.ID
	}
	return ids
}

func tunnelIDs(views []TunnelView) []uint64 {
	ids := make([]uint64, len(views))
	for i, v := range views {
		ids[i] = v.ID
	}
	return ids
}

func assertTunnelView(t *testing.T, got, want TunnelView) {
	t.Helper()
	if got.ID != want.ID || got.Host != want.Host || got.Port != want.Port ||
		!got.StartedAt.Equal(want.StartedAt) || got.BytesUp != want.BytesUp || got.BytesDown != want.BytesDown {
		t.Fatalf("tunnel view = %+v, want %+v", got, want)
	}
}

func jsonKeys(t *testing.T, v any) map[string]bool {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %T: %v", v, err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal %T: %v", v, err)
	}
	keys := make(map[string]bool, len(m))
	for k := range m {
		keys[k] = true
	}
	return keys
}

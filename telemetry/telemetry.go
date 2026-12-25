// Package telemetry keeps an in-memory, always-safe view of proxy activity: a
// bounded ring of recent events, running counters, active tunnels and a
// non-blocking fan-out feed for live dashboards.
//
// Only publishable fields belong in Event: callers pass the hostname, the path
// and byte counts, never query strings, headers or credentials.
package telemetry

import (
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// defaultCapacity applies when New gets a non-positive ring size.
	defaultCapacity = 1000
	// rateWindow is the sliding window behind requests_per_min.
	rateWindow = 60 * time.Second
	// subscriberBuffer bounds subscriber memory: a slow reader drops events
	// instead of stalling Record.
	subscriberBuffer = 256
	maxTopHosts      = 8
	defaultLimit     = 200
	maxLimit         = 1000
)

// Event describes one request or one CONNECT tunnel. A tunnel gets its row
// when it opens (TunnelID links it to the active tunnel) and the row is
// finalized in place, same ID, when the tunnel closes.
type Event struct {
	ID         uint64    `json:"id"`
	Time       time.Time `json:"time"`
	Kind       string    `json:"kind"` // "http" | "connect"
	Method     string    `json:"method"`
	Host       string    `json:"host"` // hostname only (no port)
	Path       string    `json:"path"` // path only, NEVER the query string
	Status     int       `json:"status"`
	DurationMs int64     `json:"duration_ms"`
	BytesIn    int64     `json:"bytes_in"`
	BytesOut   int64     `json:"bytes_out"`
	Blocked    bool      `json:"blocked,omitempty"`
	TunnelID   uint64    `json:"tunnel_id,omitempty"` // CONNECT rows: id of the tunnel while it is open
}

// HostCount is the number of recorded events for one host.
type HostCount struct {
	Host  string `json:"host"`
	Count int64  `json:"count"`
}

// Stats is the aggregate view served to the dashboard.
type Stats struct {
	StartedAt      time.Time   `json:"started_at"`
	UptimeS        int64       `json:"uptime_s"`
	RequestsTotal  int64       `json:"requests_total"`
	RequestsPerMin int         `json:"requests_per_min"`
	BytesIn        int64       `json:"bytes_in"`
	BytesOut       int64       `json:"bytes_out"`
	BlockedTotal   int64       `json:"blocked_total"`
	ErrorsTotal    int64       `json:"errors_total"`
	Inflight       int         `json:"inflight"`
	TunnelsActive  int         `json:"tunnels_active"`
	TunnelsTotal   int64       `json:"tunnels_total"`
	TopHosts       []HostCount `json:"top_hosts"` // up to 8, count desc, tie host asc
}

// Filter narrows Requests. Zero values mean "no restriction".
type Filter struct {
	Limit  int    // <=0 => 200; >1000 => 1000
	Host   string // case-insensitive substring on Event.Host
	Kind   string // "" | "http" | "connect"
	Status string // "" | "2xx" | "3xx" | "4xx" | "5xx" | "blocked"
}

// TunnelView is a point-in-time copy of an active tunnel.
type TunnelView struct {
	ID        uint64    `json:"id"`
	Host      string    `json:"host"`
	Port      string    `json:"port"`
	StartedAt time.Time `json:"started_at"`
	BytesUp   int64     `json:"bytes_up"`
	BytesDown int64     `json:"bytes_down"`
}

// Collector owns the ring, counters, tunnels and subscriber set. A nil
// *Collector is usable everywhere: mutators become no-ops and readers return
// empty results.
type Collector struct {
	mu    sync.Mutex
	now   func() time.Time
	start time.Time
	cap   int

	events []Event
	next   int // ring index of the next write
	size   int // number of stored events, <= cap

	nextID uint64

	requestsTotal int64
	bytesIn       int64
	bytesOut      int64
	blockedTotal  int64
	errorsTotal   int64
	hostCounts    map[string]int64
	window        []time.Time // timestamps of events still inside rateWindow

	nextTunnelID uint64
	tunnelsTotal int64
	tunnels      map[uint64]*Tunnel

	subscribers map[chan Event]struct{}

	inflight atomic.Int64
}

// New returns a Collector whose ring holds at most capacity events
// (capacity <= 0 => 1000).
func New(capacity int) *Collector {
	return NewWithClock(capacity, nil)
}

// NewWithClock is New with an injectable clock for tests; a nil now means
// time.Now.
func NewWithClock(capacity int, now func() time.Time) *Collector {
	if capacity <= 0 {
		capacity = defaultCapacity
	}
	if now == nil {
		now = time.Now
	}
	return &Collector{
		now:         now,
		start:       now(),
		cap:         capacity,
		events:      make([]Event, capacity),
		hostCounts:  make(map[string]int64),
		window:      make([]time.Time, 0, 64),
		tunnels:     make(map[uint64]*Tunnel),
		subscribers: make(map[chan Event]struct{}),
	}
}

// Record stores ev, assigning the next monotonic ID (from 1) and stamping Time
// from the collector clock when it is zero. It returns the assigned ID, or 0
// for a nil collector.
func (c *Collector) Record(ev Event) uint64 {
	if c == nil {
		return 0
	}
	now := c.now()
	if ev.Time.IsZero() {
		ev.Time = now
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storeLocked(ev, now).ID
}

// FinalizeEvent completes an event that was recorded while its CONNECT tunnel
// was still open. When the row is still in the ring it is replaced in place,
// keeping its ID and position, and re-broadcast to subscribers so a live
// dashboard refreshes the row instead of appending a duplicate; byte totals
// are adjusted by the delta. When the original row has since left the ring
// (wrapped or Cleared) final is recorded as a fresh event so the traffic is
// never lost. Nil-safe.
func (c *Collector) FinalizeEvent(final Event) Event {
	if c == nil {
		return final
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if final.ID != 0 {
		for i := range c.events {
			old := c.events[i]
			if old.ID != final.ID {
				continue
			}
			c.bytesIn += final.BytesIn - old.BytesIn
			c.bytesOut += final.BytesOut - old.BytesOut
			if final.Blocked && !old.Blocked {
				c.blockedTotal++
			}
			if old.Status < 500 && final.Status >= 500 {
				c.errorsTotal++
			}
			c.events[i] = final
			c.broadcastLocked(final)
			return final
		}
	}
	final.ID = 0
	return c.storeLocked(final, now)
}

// storeLocked assigns the next ID, writes the ring and updates counters, the
// rate window and subscribers. c.mu must be held; it returns the stored event.
func (c *Collector) storeLocked(ev Event, now time.Time) Event {
	c.nextID++
	ev.ID = c.nextID

	c.events[c.next] = ev
	c.next = (c.next + 1) % c.cap
	if c.size < c.cap {
		c.size++
	}

	c.requestsTotal++
	c.bytesIn += ev.BytesIn
	c.bytesOut += ev.BytesOut
	if ev.Blocked {
		c.blockedTotal++
	}
	if ev.Status >= 500 {
		c.errorsTotal++
	}
	// A nameless host would render as an empty row in top_hosts, so only real
	// hostnames are ranked.
	if ev.Host != "" {
		c.hostCounts[ev.Host]++
	}
	c.window = append(c.window, ev.Time)
	c.pruneWindowLocked(now)

	c.broadcastLocked(ev)
	return ev
}

func (c *Collector) broadcastLocked(ev Event) {
	for ch := range c.subscribers {
		select {
		case ch <- ev:
		default: // slow subscriber: drop rather than block the proxy
		}
	}
}

// ClearEvents empties the ring and reports how many events it held. Counters,
// IDs and the rate window are intentionally left alone: clearing the log is a
// display action, not a stats reset.
func (c *Collector) ClearEvents() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	removed := c.size
	for i := range c.events {
		c.events[i] = Event{}
	}
	c.next = 0
	c.size = 0
	return removed
}

// Requests returns matching events newest first, truncated to the clamped
// filter limit.
func (c *Collector) Requests(f Filter) []Event {
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLimit
	} else if limit > maxLimit {
		limit = maxLimit
	}
	if c == nil {
		return []Event{}
	}
	hostNeedle := strings.ToLower(f.Host)
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	capacity := c.size
	if capacity > limit {
		capacity = limit
	}
	out := make([]Event, 0, capacity)
	for i := 0; i < c.size && len(out) < limit; i++ {
		idx := (c.next - 1 - i + c.cap) % c.cap
		ev := c.events[idx]
		// A tunnel's row is written when the tunnel opens; while it is still
		// active, overlay its live byte counts and age so polling clients see
		// the transfer growing instead of a zeroed row.
		if ev.TunnelID != 0 {
			if t, ok := c.tunnels[ev.TunnelID]; ok {
				up, down := t.Bytes()
				ev.BytesIn, ev.BytesOut = up, down
				ev.DurationMs = now.Sub(t.startedAt).Milliseconds()
			}
		}
		if matches(f, hostNeedle, ev) {
			out = append(out, ev)
		}
	}
	return out
}

// Snapshot returns the aggregate counters as of the collector clock.
func (c *Collector) Snapshot() Stats {
	if c == nil {
		return Stats{TopHosts: []HostCount{}}
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneWindowLocked(now)

	// Tunnels still open have not been finalized into the counters yet; add
	// their live bytes so the DOWNLOADED/UPLOADED tiles move while a transfer
	// runs instead of sitting frozen until the tunnel closes.
	bytesIn, bytesOut := c.bytesIn, c.bytesOut
	for _, t := range c.tunnels {
		up, down := t.Bytes()
		bytesIn += up
		bytesOut += down
	}

	uptime := int64(now.Sub(c.start) / time.Second)
	if uptime < 0 {
		uptime = 0 // a backwards clock must not render as a negative uptime
	}
	return Stats{
		StartedAt:      c.start,
		UptimeS:        uptime,
		RequestsTotal:  c.requestsTotal,
		RequestsPerMin: len(c.window),
		BytesIn:        bytesIn,
		BytesOut:       bytesOut,
		BlockedTotal:   c.blockedTotal,
		ErrorsTotal:    c.errorsTotal,
		Inflight:       int(c.inflight.Load()),
		TunnelsActive:  len(c.tunnels),
		TunnelsTotal:   c.tunnelsTotal,
		TopHosts:       c.topHostsLocked(),
	}
}

// IncInflight marks one request as started.
func (c *Collector) IncInflight() {
	if c == nil {
		return
	}
	c.inflight.Add(1)
}

// DecInflight marks one request as finished. It clamps at zero so a stray
// decrement cannot show a negative gauge on the dashboard.
func (c *Collector) DecInflight() {
	if c == nil {
		return
	}
	for {
		n := c.inflight.Load()
		if n <= 0 || c.inflight.CompareAndSwap(n, n-1) {
			return
		}
	}
}

// Subscribe returns a buffered channel of future events and a cancel func that
// removes the subscriber and closes the channel. Sends never block: when the
// buffer is full the event is dropped for that subscriber.
func (c *Collector) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, subscriberBuffer)

	c.mu.Lock()
	c.subscribers[ch] = struct{}{}
	c.mu.Unlock()

	cancel := func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		// Closing happens under the same lock Record holds while sending, so a
		// send can never race a close; the membership check makes cancel
		// idempotent.
		if _, ok := c.subscribers[ch]; ok {
			delete(c.subscribers, ch)
			close(ch)
		}
	}
	return ch, cancel
}

// TunnelOpen registers a new active tunnel and returns it. It returns nil for a
// nil collector, which lets callers skip tunnel accounting entirely.
func (c *Collector) TunnelOpen(host, port string) *Tunnel {
	if c == nil {
		return nil
	}
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()

	c.nextTunnelID++
	c.tunnelsTotal++
	t := &Tunnel{
		ID:        c.nextTunnelID,
		host:      host,
		port:      port,
		startedAt: now,
	}
	c.tunnels[t.ID] = t
	return t
}

// TunnelClose removes a tunnel from the active set. Unknown or repeated IDs
// are ignored.
func (c *Collector) TunnelClose(id uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.tunnels, id)
	c.mu.Unlock()
}

// Tunnels returns the active tunnels sorted by start time, then ID. A nil
// collector returns nil; a live collector with no tunnels returns an empty,
// non-nil slice so JSON renders [].
func (c *Collector) Tunnels() []TunnelView {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	views := make([]TunnelView, 0, len(c.tunnels))
	for _, t := range c.tunnels {
		up, down := t.Bytes()
		views = append(views, TunnelView{
			ID:        t.ID,
			Host:      t.host,
			Port:      t.port,
			StartedAt: t.startedAt,
			BytesUp:   up,
			BytesDown: down,
		})
	}
	c.mu.Unlock()

	sort.Slice(views, func(i, j int) bool {
		if !views[i].StartedAt.Equal(views[j].StartedAt) {
			return views[i].StartedAt.Before(views[j].StartedAt)
		}
		return views[i].ID < views[j].ID
	})
	return views
}

// Tunnel is one live CONNECT tunnel. ID is exported so callers can pair
// TunnelOpen with a deferred TunnelClose(tw.ID); the byte counters are atomic
// because the copy goroutines update them without touching the collector lock.
type Tunnel struct {
	ID uint64

	host      string
	port      string
	startedAt time.Time

	up   atomic.Int64
	down atomic.Int64
}

// AddUp accounts n bytes copied from client to upstream. Nil-safe.
func (t *Tunnel) AddUp(n int64) {
	if t == nil {
		return
	}
	t.up.Add(n)
}

// AddDown accounts n bytes copied from upstream to client. Nil-safe.
func (t *Tunnel) AddDown(n int64) {
	if t == nil {
		return
	}
	t.down.Add(n)
}

// Bytes returns the current up/down totals. Nil-safe.
func (t *Tunnel) Bytes() (up, down int64) {
	if t == nil {
		return 0, 0
	}
	return t.up.Load(), t.down.Load()
}

func (c *Collector) pruneWindowLocked(now time.Time) {
	cutoff := now.Add(-rateWindow)
	kept := c.window[:0]
	for _, ts := range c.window {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	for i := len(kept); i < len(c.window); i++ {
		c.window[i] = time.Time{}
	}
	c.window = kept
}

func (c *Collector) topHostsLocked() []HostCount {
	top := make([]HostCount, 0, len(c.hostCounts))
	for host, count := range c.hostCounts {
		top = append(top, HostCount{Host: host, Count: count})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Count != top[j].Count {
			return top[i].Count > top[j].Count
		}
		return top[i].Host < top[j].Host
	})
	if len(top) > maxTopHosts {
		top = top[:maxTopHosts]
	}
	return top
}

func matches(f Filter, hostNeedle string, ev Event) bool {
	if f.Kind != "" && ev.Kind != f.Kind {
		return false
	}
	if hostNeedle != "" && !strings.Contains(strings.ToLower(ev.Host), hostNeedle) {
		return false
	}
	switch f.Status {
	case "":
		return true
	case "blocked":
		return ev.Blocked
	case "2xx", "3xx", "4xx", "5xx":
		return ev.Status/100 == int(f.Status[0]-'0')
	default:
		return false // unknown selectors match nothing rather than everything
	}
}

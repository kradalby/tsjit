package serve

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/api"
	"github.com/kradalby/tsjit/policy"
	"github.com/kradalby/tsjit/tailscaletest"
)

const (
	host = "tsjit." + tailscaletest.Domain
	// secret is in every reason, to find it where it must not be. No request ID
	// can hold it by chance.
	secret = "SECRET"
	// refresh is how old an open page can be after only time or the policy
	// changed something.
	refresh = 15 * time.Second
	// reread is how old an open list can be after something happened outside of
	// tsjit, with the time that a hung read takes.
	reread = 5*time.Minute + refresh + hold
	// hold is how long the list may wait for Tailscale.
	hold = 10 * time.Second
)

var (
	levels = []access.Level{"deploy", "elevated"}
	attrs  = []access.Attribute{"custom:jitDeploy", "custom:jitElevated", "custom:jitSpare"}
	// What a person, an agent or the policy could write to break the page.
	hostile = []string{
		"Because", `</blockquote><script>alert("1")</script>`, "a\r\n\r\ndata: b\rid: c", "\u202eevil\u3164", "'\"&amp;<",
	}
)

// rights are what the policy grants a device in the model.
type rights struct {
	request map[access.Level]access.Offer
	approve []access.Level
}

// place is where an attribute can be on.
type place struct {
	device int
	attr   access.Attribute
}

// tried is the level that a person approved last for a place, and until when
// that matters. What may be open matters without an end.
type tried struct {
	level access.Level
	until time.Time
}

type asked struct {
	device int
	level  access.Level
	id     access.RequestID
	reason string
	state  access.State
	until  time.Time
	by     tailcfg.UserID
	// answered is when the last answer was done, also if it failed.
	answered time.Time
	// addr is the one that the device last asked from.
	addr string
	// offer is what the page shows, and for an open request what it opened.
	offer access.Offer
}

func (a *asked) place() place { return place{a.device, a.offer.Attr} }

// now is the state after what time alone changes.
func (a *asked) now() access.State {
	if !time.Now().Before(a.until) {
		switch a.state {
		case access.StateWaiting:
			return access.StateExpired
		case access.StateOpen:
			return access.StateEnded
		case access.StateDenied, access.StateExpired, access.StateEnded:
		}
	}

	return a.state
}

// left is when it no longer waited. It does not run out during an answer.
func (a *asked) left() time.Time {
	if a.state == access.StateWaiting && a.until.After(a.answered) {
		return a.until
	}

	return a.answered
}

// denied means that a denial still counts.
func (a *asked) denied() bool { return a.state == access.StateDenied && time.Now().Before(a.until) }

type tab struct {
	person int
	id     access.RequestID
}

// watch is a page that stays open.
type watch struct {
	person int
	path   string
	// asked is nil for the lists.
	asked *asked
	// open means the list of what is open, not the one of what waits.
	open bool
	// outside is the value of the model that the list can know of.
	outside int
	sink    *sink
	// shows is the part of the page that the stream replaces.
	shows string
	leave context.CancelFunc
	// lost is when the person last lost the right to it, if ever.
	lost time.Time
}

// waiter is a call that waits for an answer.
type waiter struct {
	asked *asked
	until time.Time
	done  chan struct{}
	code  int
	body  string
	// at is when it was over.
	at time.Time
}

// sink is a browser's end of a stream, and the place for the log.
type sink struct {
	mu     sync.Mutex
	header http.Header
	buf    bytes.Buffer
	// last is when something last came.
	last  time.Time
	ended bool
}

func (s *sink) Header() http.Header { return s.header }
func (s *sink) WriteHeader(int)     {}
func (s *sink) Flush()              {}

func (s *sink) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.last = time.Now()

	return s.buf.Write(b)
}

func (s *sink) end() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.ended = true
}

// take returns what came since the last time, when, and whether that was all.
func (s *sink) take() (string, time.Time, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	defer s.buf.Reset()

	return s.buf.String(), s.last, s.ended
}

// model drives the real handlers and says what they must do. It knows the
// rules, not the code: what is open is read from the fake Tailscale.
type model struct {
	tailnet *tailscaletest.Tailnet
	tail    *tailscaletest.API
	store   *access.Store
	h       *Handlers
	log     *sink
	// stop ends what waits on a tsjit that is restarted.
	stop context.CancelFunc
	ctx  context.Context //nolint:containedctx // of the running tsjit

	rights []rights
	// policy guards the rights while things happen at the same time.
	policy sync.Mutex
	asked  []*asked
	// approved holds the end of what a person opened.
	approved map[place]time.Time
	// tried is what an answer opened or may have opened.
	tried map[place]tried
	// suspect is what the page called maybe open.
	suspect map[place]bool
	broken  map[string]bool
	tabs    map[tab]access.Offer
	watches []*watch
	waiters []*waiter
	// stale means that an open page may be old, since only time or the policy
	// changed something. seen is when that was judged.
	stale bool
	seen  time.Time
	// outside counts what happened to Tailscale without tsjit, last at then.
	outside int
	then    time.Time
	// held is until when a read that began before a repair may hang.
	held time.Time

	// line is how the running tsjit reaches Tailscale.
	line *line

	mute     bool
	moves    int
	notified atomic.Int32
	reached  map[string]int
}

func (m *model) Notify(ctx context.Context, _ access.Request) error {
	if d, ok := ctx.Value(delaysKey{}).(*delays); ok {
		time.Sleep(d.next()) //nolint:forbidigo // synctest's clock
	}

	m.notified.Add(1)

	if m.mute {
		return errors.New("Discord is down")
	}

	return nil
}

func newModel(t require.TestingT, reached map[string]int) *model {
	m := &model{
		tail: &tailscaletest.API{},
		tailnet: &tailscaletest.Tailnet{Peers: []tailscaletest.Peer{
			{Addr: "100.64.0.1", ID: "nBox", Name: "box", Tags: []string{"tag:dev"}},
			{Addr: "100.64.0.2", ID: "nServer", Name: "server", Tags: []string{"tag:dev"}},
			// Ada's laptop can ask and answer, but not both for one request.
			{Addr: "100.64.0.3", ID: "nLaptop", Name: "laptop", UserID: 1, User: "Ada <b>"},
			{Addr: "100.64.0.4", ID: "nPhone", Name: "phone", UserID: 1, User: "Ada <b>"},
			{Addr: "100.64.0.5", ID: "nTablet", Name: "tablet", UserID: 2, User: "Grace"},
		}},
		approved: map[place]time.Time{}, suspect: map[place]bool{}, broken: map[string]bool{},
		log: &sink{}, reached: reached, seen: time.Now(),
	}
	m.rights = make([]rights, len(m.tailnet.Peers))
	// Tailscale takes its time, and an access is over at its end all the same.
	m.tail.Linger(time.Hour)
	m.start(t)

	return m
}

// start is also a restart: only Tailscale remembers.
func (m *model) start(t require.TestingT) {
	if m.stop != nil {
		m.stop()
	}

	m.ctx, m.stop = context.WithCancel(context.Background())
	log := slog.New(slog.NewTextHandler(m.log, &slog.HandlerOptions{Level: slog.LevelDebug}))

	reader, err := policy.NewReader(m.tailnet, log)
	require.NoError(t, err)

	m.line = &line{to: slow{m.tail}}

	attributes, err := access.NewTailscale(access.TailscaleConfig{HTTP: &http.Client{Transport: m.line}})
	require.NoError(t, err)

	m.store, err = access.New(access.Config{
		Attributes: attributes, Rights: reader, Notifier: m, Registerer: prometheus.NewRegistry(), Log: log,
	})
	require.NoError(t, err)

	m.h, err = NewHandlers(m.store, reader, "https://"+host, "https://"+host+":8443", log)
	require.NoError(t, err)

	m.asked, m.watches, m.waiters, m.tabs, m.tried = nil, nil, nil, map[tab]access.Offer{}, map[place]tried{}
}

func (m *model) request(ctx context.Context, from int, method, path, contentType, body string) *http.Request {
	r := httptest.NewRequestWithContext(ctx, method, "https://"+host+path, strings.NewReader(body))
	r.RemoteAddr = m.tailnet.Peers[from].Addr + ":4711"
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("Sec-Fetch-Site", "same-origin")

	return r
}

func (m *model) call(h http.Handler, from int, method, path, contentType, body string) (int, string) {
	// A caller does not wait for ever, also when Tailscale does not answer.
	ctx, cancel := context.WithTimeout(m.ctx, time.Minute)
	defer cancel()

	w := httptest.NewRecorder()
	h.ServeHTTP(w, m.request(ctx, from, method, path, contentType, body))

	return w.Code, w.Body.String()
}

func (m *model) get(person int, path string) (int, string) {
	return m.call(m.h.Page, person, http.MethodGet, path, "", "")
}

func (m *model) post(person int, path string, form url.Values) (int, string) {
	return m.call(m.h.Page, person, http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode())
}

// agent calls the API over HTTP or MCP, which must answer the same.
func (m *model) agent(t *rapid.T, from int, method, path, tool string, args map[string]any) (int, string) {
	if rapid.Bool().Draw(t, "over HTTP") {
		body := ""

		if method == http.MethodPost {
			b, err := json.Marshal(args)
			require.NoError(t, err)

			body = string(b)
		}

		return m.call(m.h.API, from, method, path, "application/json", body)
	}

	m.reached["over MCP"]++

	b, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": args},
	})
	require.NoError(t, err)

	status, body := m.call(m.h.API, from, http.MethodPost, "/mcp", "application/json", string(b))
	if status != http.StatusOK {
		return status, body
	}

	var out struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}

	require.NoError(t, json.Unmarshal([]byte(body), &out), body)
	require.NotEmpty(t, out.Result.Content, body)

	text := out.Result.Content[0].Text
	if !out.Result.IsError {
		return status, text
	}

	var refused api.Error

	require.NoError(t, json.Unmarshal([]byte(text), &refused), text)

	return refused.Status, text
}

func (m *model) isOn(p place) (tailscaletest.Attribute, bool) {
	return m.tail.Attribute(m.tailnet.Peers[p.device].ID, string(p.attr))
}

func (m *model) isPerson(device int) bool { return len(m.tailnet.Peers[device].Tags) == 0 }

func (m *model) mayAnswer(person int, l access.Level) bool {
	return m.isPerson(person) && slices.Contains(m.rights[person].approve, l)
}

func (m *model) mayLookAt(person int, a *asked) bool {
	if a == nil {
		return m.isPerson(person) && len(m.rights[person].approve) > 0
	}

	return m.mayAnswer(person, a.level)
}

// live is the request that a new ask must return.
func (m *model) live(device int, l access.Level) *asked {
	i := slices.IndexFunc(m.asked, func(a *asked) bool {
		return a.device == device && a.level == l && (a.now() == access.StateWaiting || a.denied())
	})
	if i < 0 {
		return nil
	}

	return m.asked[i]
}

// opener is the request that opened an attribute, unless a restart forgot it.
func (m *model) opener(p place) *asked {
	i := slices.IndexFunc(m.asked, func(a *asked) bool { return a.place() == p && a.now() == access.StateOpen })
	if i < 0 {
		return nil
	}

	return m.asked[i]
}

func (m *model) endOpen(p place) {
	if a := m.opener(p); a != nil {
		a.state, a.until = access.StateEnded, time.Now()
	}
}

// levelOf is the level that a place has for who sees and closes it: what the
// policy says now, or else what it was opened for.
func (m *model) levelOf(p place) (access.Level, bool) {
	for l, o := range m.rights[p.device].request {
		if o.Attr == p.attr {
			return l, true
		}
	}

	return m.levelOfTried(p)
}

func (m *model) levelOfTried(p place) (access.Level, bool) {
	if last, ok := m.tried[p]; ok && (last.until.IsZero() || time.Now().Before(last.until)) {
		return last.level, true
	}

	return "", false
}

func drawDevice(t *rapid.T, m *model) int {
	return rapid.IntRange(0, len(m.rights)-1).Draw(t, "device")
}

// drawPerson is mostly one of the devices that can answer.
func drawPerson(t *rapid.T, m *model) int {
	person := rapid.SampledFrom([]int{4, 3, 2, 4, 3, 2, 4, 3, 1, 0}).Draw(t, "person")
	if len(m.rights) > 5 && rapid.Bool().Draw(t, "a new device") {
		return rapid.IntRange(5, len(m.rights)-1).Draw(t, "new device")
	}

	return person
}

// drawAnswerer is mostly somebody who may answer for a level.
func drawAnswerer(t *rapid.T, m *model, l access.Level) int {
	var able []int

	for person := range m.rights {
		if m.mayAnswer(person, l) {
			able = append(able, person)
		}
	}

	if len(able) == 0 || rapid.IntRange(0, 3).Draw(t, "anybody") == 0 {
		return drawPerson(t, m)
	}

	return rapid.SampledFrom(able).Draw(t, "able person")
}

// drawOpen is mostly a place that a person opened, or may have opened, if there
// is one.
func drawOpen(t *rapid.T, m *model) (place, bool) {
	open := slices.DeleteFunc(m.places(), func(p place) bool {
		_, ok := m.approved[p]

		return !ok && !m.suspect[p]
	})
	if len(open) == 0 || rapid.IntRange(0, 3).Draw(t, "any place") == 0 {
		return rapid.SampledFrom(m.places()).Draw(t, "place"), false
	}

	return rapid.SampledFrom(open).Draw(t, "open place"), true
}

func drawLevel(t *rapid.T) access.Level { return rapid.SampledFrom(levels).Draw(t, "level") }

func drawAsked(t *rapid.T, m *model) *asked {
	if len(m.asked) == 0 {
		t.Skip("nothing was asked")
	}

	if rapid.IntRange(0, 2).Draw(t, "any request") > 0 {
		takes := slices.DeleteFunc(slices.Clone(m.asked), func(a *asked) bool {
			return a.now() != access.StateWaiting && !a.denied()
		})
		if len(takes) > 0 {
			return rapid.SampledFrom(takes).Draw(t, "takes an answer")
		}
	}

	return rapid.SampledFrom(m.asked).Draw(t, "asked")
}

// GoString keeps the report of a failure short.
func (a *asked) GoString() string { return fmt.Sprintf("%s by %d, %s", a.level, a.device, a.now()) }

// grant gives a device other rights, or a grant that is malformed.
func (m *model) grant(t *rapid.T, device int) {
	r := rights{request: map[access.Level]access.Offer{}}
	taken := map[access.Attribute]bool{}
	malformed := rapid.IntRange(0, 11).Draw(t, "malformed") == 0

	for i, l := range levels {
		if rapid.IntRange(0, 3).Draw(t, "offer "+string(l)) > 0 {
			o := access.Offer{
				Attr: rapid.SampledFrom([]access.Attribute{
					attrs[i], attrs[i], attrs[i], attrs[i], attrs[2], attrs[1-i],
				}).Draw(t, "attr"),
				Opens: rapid.SampledFrom([]string{"Things", "Things", "All <of>\r\rdata: \"it\""}).Draw(t, "opens"),
				Max: access.Duration(rapid.SampledFrom([]time.Duration{
					20 * time.Minute, 2 * time.Hour, 8 * time.Hour, 12 * time.Hour,
				}).Draw(t, "max")),
			}
			// Two levels may not share an attribute.
			malformed = malformed || taken[o.Attr]
			taken[o.Attr], r.request[l] = true, o
		}

		if rapid.IntRange(0, 3).Draw(t, "approve "+string(l)) > 0 {
			r.approve = append(r.approve, l)
		}
	}

	values := r.grants()
	if malformed {
		r = rights{}

		values = append(values, rapid.SampledFrom([]tailcfg.RawMessage{
			`{"approve":["deploy"],"only_on":"Monday"}`, `{"approve":[null]}`, `null`,
		}).Draw(t, "how"))
	}

	m.set(device, r, values)
}

// grants is what the policy says for these rights.
func (r rights) grants() []tailcfg.RawMessage {
	var values []tailcfg.RawMessage

	for _, l := range slices.Sorted(maps.Keys(r.request)) {
		o := r.request[l]
		values = append(values, tailcfg.RawMessage(fmt.Sprintf(`{"request":{%q:{"attr":%q,"opens":%s,"max":%q}}}`, l, o.Attr, strconv.Quote(o.Opens), o.Max)))
	}

	for _, l := range r.approve {
		values = append(values, tailcfg.RawMessage(fmt.Sprintf(`{"approve":[%q]}`, l)))
	}

	return values
}

func (m *model) give(device int, r rights) { m.set(device, r, r.grants()) }

func (m *model) set(device int, r rights, values []tailcfg.RawMessage) {
	if p := m.tailnet.Peers[device]; p.Addr == "" || p.Err != nil {
		r = rights{}
	}

	could := map[*watch]bool{}
	for _, w := range m.watches {
		could[w] = m.mayLookAt(w.person, w.asked)
	}

	m.rights[device], m.stale = r, true
	m.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[device].Caps = tailcfg.PeerCapMap{policy.Cap: values}
	})

	for _, w := range m.watches {
		if could[w] && !m.mayLookAt(w.person, w.asked) {
			w.lost = time.Now()
		}
	}
}

// cannot reports whether Tailscale fails calls with a method.
func (m *model) cannot(method string) bool { return m.broken[method] || m.broken["lose "+method] }

func (m *model) ask(t *rapid.T) { m.askAs(t, drawDevice(t, m), drawLevel(t)) }

func (m *model) askAs(t *rapid.T, device int, level access.Level) {
	reason := secret + rapid.SampledFrom(hostile).Draw(t, "reason") + rapid.SampledFrom([]string{"", strings.Repeat("ø", 250), strings.Repeat("ø", 120)}).Draw(t, "more")
	offer, offered := m.rights[device].request[level]
	live := m.live(device, level)
	p := place{device, offer.Attr}
	before, opener := m.notified.Load(), m.opener(p)

	status, body := m.agent(t, device, http.MethodPost, "/v1/requests", "request_access",
		map[string]any{"level": level, "reason": reason})

	if !offered {
		require.Equal(t, http.StatusForbidden, status, body)

		return
	}

	switch {
	case live != nil && live.state == access.StateDenied:
		live.addr = m.tailnet.Peers[device].Addr
		m.reached["asked after a denial"]++

		require.Equal(t, http.StatusConflict, status, body)

		return
	case live == nil && m.cannot(http.MethodGet):
		require.Equal(t, http.StatusBadGateway, status, body)

		return
	}

	require.Equal(t, http.StatusOK, status, body)

	var got api.Request
	require.NoError(t, json.Unmarshal([]byte(body), &got))

	if live != nil {
		live.addr = m.tailnet.Peers[device].Addr

		require.Equal(t, live.id, got.ID, "one request at a time")
		require.Equal(t, before, m.notified.Load())

		return
	}

	if attr, on := m.isOn(p); on {
		m.reached["asked while open"]++

		require.Equal(t, access.StateOpen, got.State)
		require.True(t, attr.Expiry.Equal(got.Until), "%s %s", attr.Expiry, got.Until)
		require.Equal(t, before, m.notified.Load())

		// Whoever waits or looks hears of the same end.
		if opener != nil && opener.level == level && !attr.Expiry.IsZero() && !attr.Expiry.Equal(opener.until) {
			m.reached["another end"]++
			opener.until = attr.Expiry
			m.told()
		}

		return
	}

	require.Equal(t, access.StateWaiting, got.State)
	require.Equal(t, before+1, m.notified.Load(), "people hear of it once, also when that fails")
	m.endOpen(p)
	m.told()
	m.asked = append(m.asked, &asked{
		device: device, level: level, id: got.ID, reason: clean(reason), state: got.State, offer: offer, until: got.Until,
		addr: m.tailnet.Peers[device].Addr,
	})
	require.WithinDuration(t, time.Now().Add(12*time.Hour), got.Until, time.Second)
}

// clean is what a person sees of a reason.
func clean(reason string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\u202e", " ", "\u3164", " ").Replace(reason)), " ")
}

func (m *model) levelsNow(t *rapid.T) {
	device := drawDevice(t, m)
	r := m.rights[device]
	status, body := m.agent(t, device, http.MethodGet, "/v1/levels", "list_levels", map[string]any{})

	switch {
	case len(r.request)+len(r.approve) == 0:
		if status != http.StatusForbidden {
			// A grant that is empty, not malformed.
			require.JSONEq(t, `{"levels":[]}`, body)
		}

		return
	case m.cannot(http.MethodGet):
		require.Equal(t, http.StatusBadGateway, status, body)

		return
	}

	require.Equal(t, http.StatusOK, status, body)

	var got struct {
		Levels []api.Level `json:"levels"`
	}

	require.NoError(t, json.Unmarshal([]byte(body), &got))
	require.Len(t, got.Levels, len(r.request))

	for _, l := range got.Levels {
		o := r.request[l.Name]
		attr, on := m.isOn(place{device, o.Attr})

		require.Equal(t, o.Opens, l.Opens)
		require.Equal(t, o.Max, l.Max)
		require.Equal(t, on, l.Open)
		require.True(t, attr.Expiry.Equal(l.Until), "%s %s", attr.Expiry, l.Until)
	}
}

var (
	offerRE = regexp.MustCompile(`<input name="offer" type="hidden" value="([^"]*)">`)
	liveRE  = regexp.MustCompile(`(?s)hx-sse:connect="([^"]+)">(.*)</div></main>`)
	partRE  = regexp.MustCompile(`(?s)<(?:section|article).*?</(?:section|article)>`)
	closeRE = regexp.MustCompile(`(?s)action="/close".*?<strong>([^<]*)</strong>.*?name="device" type="hidden" value="([^"]*)"><input name="attr" type="hidden" value="([^"]*)">`)
	// Text that is not escaped would end at its own tag.
	opensRE  = regexp.MustCompile(`<p class="opens">([^<]*)</p>`)
	reasonRE = regexp.MustCompile(`<blockquote>([^<]*)</blockquote>`)
	cardRE   = regexp.MustCompile(`href="/r/([^"]+)"`)
	untilRE  = regexp.MustCompile(`Open (without an end|until )`)
)

// text is what a person reads in a part of a page.
func text(body string, part *regexp.Regexp) string {
	found := part.FindStringSubmatch(body)
	if found == nil {
		return "nothing"
	}

	return html.UnescapeString(found[1])
}

// open loads the page of a request, to answer now or later.
func (m *model) open(t *rapid.T, person int, a *asked) {
	status, body := m.get(person, "/r/"+string(a.id))
	if !m.mayAnswer(person, a.level) {
		require.Equal(t, http.StatusForbidden, status)
		require.NotContains(t, body, secret)

		return
	}

	require.Equal(t, http.StatusOK, status, body)
	require.Equal(t, a.offer.Opens, text(body, opensRE))
	require.Equal(t, a.reason, text(body, reasonRE))
	require.NotContains(t, body, "<script>")
	require.NotContains(t, body, "<b>")

	takes := person != a.device && (a.now() == access.StateWaiting || a.denied() && a.by == m.tailnet.Peers[person].UserID)
	shown := offerRE.FindStringSubmatch(body)
	require.Equal(t, takes, shown != nil, "buttons when they work, and only then")

	if takes {
		require.Equal(t, a.offer.Digest(), shown[1])
		m.tabs[tab{person, a.id}] = a.offer
	}
}

func (m *model) approve(t *rapid.T) {
	a := drawAsked(t, m)
	person := drawAnswerer(t, m, a.level)

	if rapid.IntRange(0, 2).Draw(t, "old tab") > 0 {
		m.open(t, person, a)
	}

	m.approveAs(t, a, person)
}

func (m *model) approveAs(t *rapid.T, a *asked, person int) { //nolint:gocyclo // one case per rule
	saw, hasSeen := m.tabs[tab{person, a.id}]
	offer, offered := m.rights[a.device].request[a.level]
	length := rapid.SampledFrom([]time.Duration{
		30 * time.Minute, 2 * time.Hour, 30 * time.Minute, 2 * time.Hour, 8 * time.Hour, 20 * time.Minute, 12 * time.Hour, 13 * time.Hour,
	}).Draw(t, "for")

	user := m.tailnet.Peers[person].UserID
	sameMind := a.now() == access.StateWaiting
	changedMind := a.denied() && a.by == user
	button := access.Duration(length) <= offer.Max && slices.Contains([]time.Duration{30 * time.Minute, 2 * time.Hour, 8 * time.Hour}, length) ||
		length == 20*time.Minute && access.Duration(length) == offer.Max
	might := m.mayAnswer(person, a.level) && person != a.device && offered && (sameMind || changedMind) &&
		a.addr == m.tailnet.Peers[a.device].Addr
	same := hasSeen && saw == offer
	p := place{a.device, offer.Attr}
	start := time.Now()

	// tsjit allows a minute, and cuts its own end to a whole second.
	if attr, on := m.isOn(p); on && m.broken["forget"] && attr.Expiry.Sub(start.Add(length)).Abs() <= time.Minute+time.Second {
		t.Skip("what Tailscale forgets to set is there already")
	}

	form := url.Values{"for": {length.String()}}
	if hasSeen {
		form.Set("offer", saw.Digest())
	}

	status, body := m.post(person, "/r/"+string(a.id), form)

	// The page turns others away before anything happens.
	if (sameMind || changedMind) && m.mayAnswer(person, a.level) {
		a.answered = time.Now()
		m.told()
	}

	if might && !same {
		a.offer = offer

		if hasSeen {
			m.reached["the offer had changed"]++

			require.Contains(t, body, "The policy has changed")
			require.Equal(t, offer.Opens, text(body, opensRE))
		}
	}

	switch {
	case !might || !same || !button:
		require.NotEqual(t, http.StatusSeeOther, status, "approved without a right")
		require.NotEqual(t, http.StatusBadGateway, status, "Tailscale was asked without a right")

		if person == a.device && m.mayAnswer(person, a.level) && sameMind {
			m.reached["own request refused"]++
		}

		return
	case !m.cannot(http.MethodPost) && !m.cannot(http.MethodGet) && !m.broken["forget"] && !m.broken["endless"]:
		require.Equal(t, http.StatusSeeOther, status, body)

		if changedMind {
			m.reached["changed their mind"]++
		}

		m.reached["approved"]++

		attr, on := m.isOn(p)
		require.True(t, on)
		require.False(t, attr.Expiry.After(start.Add(length)), "longer than the button said")
		require.WithinDuration(t, start.Add(length), attr.Expiry, time.Second)

		comment := m.tailnet.Peers[person].User + ": " + a.reason
		if len(comment) > 200 {
			require.LessOrEqual(t, len(attr.Comment), 200)
			require.Greater(t, len(attr.Comment), 200-utf8.UTFMax)
			require.True(t, utf8.ValidString(attr.Comment))

			start, cut := strings.CutSuffix(attr.Comment, "…")
			require.True(t, cut, attr.Comment)
			require.True(t, strings.HasPrefix(comment, start), attr.Comment)
		} else {
			require.Equal(t, comment, attr.Comment)
		}
		m.endOpen(p)
		a.state, a.by, a.until, a.offer = access.StateOpen, user, attr.Expiry, offer
		m.approved[p], m.tried[p] = attr.Expiry, tried{a.level, attr.Expiry}
		delete(m.suspect, p)
		m.logged(t, "access answered", "answer=approve", a.device, a.level, person)

		return
	}

	require.Equal(t, http.StatusBadGateway, status, body)
	delete(m.approved, p)
	m.tried[p] = tried{a.level, start.Add(length).Truncate(time.Second)}

	if strings.Contains(body, "left nothing open") {
		m.reached["failed closed"]++

		_, on := m.isOn(p)
		require.False(t, on, "the page says that it is not open")
		m.endOpen(p)
		delete(m.suspect, p)

		return
	}

	m.reached["maybe open"]++

	require.Contains(t, body, "may be open")
	require.True(t, m.cannot(http.MethodDelete), "the undo works")

	m.suspect[p], m.tried[p] = true, tried{level: a.level}
}

// halfOpen has an approval fail so that nobody can say what is open, and then
// takes the offer away. Chance rarely does all of that.
func (m *model) halfOpen(t *rapid.T) {
	a := drawAsked(t, m)
	offer, offered := m.rights[a.device].request[a.level]
	p := place{a.device, offer.Attr}

	m.repairTailscale(t)

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		m.broken[method] = true
		m.tail.Refuse(method, tailscaletest.PlanRefusal)
	}

	person := drawAnswerer(t, m, a.level)
	m.open(t, person, a)
	m.approveAs(t, a, person)
	m.repairTailscale(t)

	if !offered || !m.suspect[p] {
		return
	}

	m.reached["half open"]++
	m.give(a.device, rights{approve: m.rights[a.device].approve})

	if rapid.Bool().Draw(t, "much later") {
		m.leave()
		pass(t, time.Hour, 3)
	}

	m.index(t)
	m.closeAs(t, p, drawAnswerer(t, m, a.level))
}

// logged checks the last line about an answer: device, level and person.
func (m *model) logged(t *rapid.T, message, more string, device int, l access.Level, person int) {
	m.log.mu.Lock()
	defer m.log.mu.Unlock()

	lines := slices.DeleteFunc(strings.Split(m.log.buf.String(), "\n"), func(s string) bool { return !strings.Contains(s, message) })
	require.NotEmpty(t, lines, "%s is not in the log", message)

	for _, want := range []string{more, "device=" + m.tailnet.Peers[device].Name, "level=" + string(l), "person=", m.tailnet.Peers[person].User} {
		require.Contains(t, lines[len(lines)-1], want)
	}
}

func (m *model) deny(t *rapid.T) {
	a, person := drawAsked(t, m), drawPerson(t, m)
	may := m.mayAnswer(person, a.level) && person != a.device && a.now() == access.StateWaiting

	status, body := m.post(person, "/r/"+string(a.id), url.Values{"answer": {"deny"}})
	require.Equal(t, may, status == http.StatusSeeOther, "%d %s", status, body)

	if may {
		a.answered = time.Now()
		m.told()
		m.reached["denied"]++
		a.state, a.by, a.until = access.StateDenied, m.tailnet.Peers[person].UserID, time.Now().Add(time.Hour)
		m.logged(t, "access answered", "answer=deny", a.device, a.level, person)
	}
}

func (m *model) close(t *rapid.T) {
	p, _ := drawOpen(t, m)
	level, _ := m.levelOf(p)
	m.closeAs(t, p, drawAnswerer(t, m, level))
}

func (m *model) closeAs(t *rapid.T, p place, person int) {
	level, known := m.levelOf(p)
	may := known && m.mayAnswer(person, level)
	_, offered := m.rights[p.device].request[level]

	status, body := m.post(person, "/close", m.closeForm(p))
	_, on := m.isOn(p)
	// Without a good answer, also for a device that has left, tsjit looks.
	answers := !m.cannot(http.MethodDelete) && m.tailnet.Peers[p.device].Addr != ""
	looks := !m.cannot(http.MethodGet)
	works := answers || looks && !on
	require.Equal(t, may && works, status == http.StatusSeeOther, "%d %s", status, body)

	if !may {
		return
	}

	m.told()

	if _, ok := m.approved[p]; ok && !on {
		m.reached["closed"]++

		if !offered {
			m.reached["closed without an offer"]++
		}
	}

	if !works {
		require.Equal(t, looks, strings.Contains(body, "This is still open"))
		require.Equal(t, !looks, strings.Contains(body, "cannot tell"))
	}

	if on {
		require.False(t, works, "closed, but still open")

		return
	}

	delete(m.approved, p)
	delete(m.suspect, p)

	if works {
		m.endOpen(p)
		delete(m.tried, p)
		m.logged(t, "access closed", "", p.device, level, person)
	}
}

func (m *model) closeForm(p place) url.Values {
	return url.Values{"device": {string(m.tailnet.Peers[p.device].ID)}, "attr": {string(p.attr)}}
}

// wrong does something good, but for one thing that is wrong with it. Nothing
// comes of it.
func (m *model) wrong(t *rapid.T) {
	if m.broken["lose GET"] {
		t.Skip("time passes meanwhile, and changes things itself")
	}

	a := drawAsked(t, m)
	person := drawAnswerer(t, m, a.level)
	offer, offered := m.rights[a.device].request[a.level]
	form := url.Values{"for": {min(30*time.Minute, time.Duration(offer.Max)).String()}, "offer": {offer.Digest()}}
	handler, method, path := m.h.Page, http.MethodPost, "/r/"+string(a.id)
	contentType, body, site := "application/x-www-form-urlencoded", "", "same-origin"
	junk := rapid.SampledFrom([]string{"", "0", "-30m", "31m", "13h", "1ns", "9999999h", "null", "%zz", "\x00", "'"})

	if rapid.Bool().Draw(t, "to close") {
		p, _ := drawOpen(t, m)
		path, form = "/close", m.closeForm(p)
	}

	what := rapid.SampledFrom([]string{
		"method", "value", "two times", "a time and a denial", "site", "type", "in the query", "person", "path", "request", "request",
	}).Draw(t, "wrong")

	switch what {
	case "method":
		method = rapid.SampledFrom([]string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete}).Draw(t, "method")
	case "value":
		// A good tap with an old offer changes the offer.
		keys := []string{"for"}
		if offered && a.offer == offer {
			keys = append(keys, "offer")
		}

		if path == "/close" {
			keys = []string{"device", "attr"}
		}

		form.Set(rapid.SampledFrom(keys).Draw(t, "key"), junk.Draw(t, "value"))
	case "two times", "a time and a denial":
		if path == "/close" {
			t.Skip("a close has neither")
		}

		if what == "two times" {
			form.Add("for", form.Get("for"))
		} else {
			form.Set("answer", "deny")
		}
	case "site":
		site = "cross-site"
	case "type":
		contentType = "application/json"
	case "in the query":
		path, form = path+"?"+form.Encode(), nil
	case "person":
		person = drawDevice(t, m)
		if m.mayAnswer(person, a.level) && person != a.device || path == "/close" {
			t.Skip("they may")
		}
	case "path":
		path += "/" + url.PathEscape(junk.Draw(t, "path"))
	case "request":
		handler, person, path, contentType = m.h.API, a.device, "/v1/requests", "application/json"
		body = rapid.SampledFrom([]string{
			`{"level":"nobody","reason":"x"}`, `{"level":null,"reason":"x"}`, `{"level":"deploy"}`, `{"level":"deploy","reason":""}`,
			`{"level":"deploy","level":"elevated","reason":"x"}`, `{"level":"deploy","reason":"x","for":"2h"}`, `[]`, `null`, `{"level":"deploy"`,
			`{"level":"deploy","reason":"` + strings.Repeat("x", 1<<20) + `"}`,
		}).Draw(t, "body")
	}

	if body == "" {
		body = form.Encode()
	}

	state := func() string {
		all := []any{m.notified.Load()}

		for _, p := range m.places() {
			if attr, on := m.isOn(p); on {
				all = append(all, "\n", p, attr)
			}
		}

		for _, a := range m.asked {
			r, err := m.store.Get(a.id)
			all = append(all, "\n", r, err)
		}

		return fmt.Sprint(all...)
	}
	before := state()

	r := m.request(m.ctx, person, method, path, contentType, body)
	r.Header.Set("Sec-Fetch-Site", site)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	require.True(t, w.Code < http.StatusInternalServerError || w.Code == http.StatusBadGateway && m.isUnknown(), "%d %s", w.Code, w.Body)
	require.NotEqual(t, http.StatusSeeOther, w.Code, "it was taken for good")
	require.Equal(t, before, state(), "%s %s %q changed something", method, path, body)
	m.reached["wrong: "+what]++
}

// takeBack takes the rights of a device that has something open.
func (m *model) takeBack(t *rapid.T) {
	p, open := drawOpen(t, m)
	if !open {
		t.Skip("nothing is open")
	}

	// Mostly all of it, and then somebody looks.
	if rapid.IntRange(0, 2).Draw(t, "other rights") == 0 {
		m.grant(t, p.device)
	} else {
		m.give(p.device, rights{})
	}

	m.index(t)
}

// remove takes an attribute away in the admin console.
func (m *model) remove(t *rapid.T) {
	p, _ := drawOpen(t, m)
	m.removeAt(p)
}

func (m *model) removeAt(p place) {
	m.tail.Set(m.tailnet.Peers[p.device].ID, string(p.attr), tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(-time.Hour)})
	m.elsewhere()
	delete(m.approved, p)
	delete(m.suspect, p)
}

func (m *model) places() []place {
	var places []place

	for device := range m.rights {
		for _, attr := range attrs {
			places = append(places, place{device, attr})
		}
	}

	return places
}

// index checks the whole list: what waits for a person, and what they may close.
func (m *model) index(t *rapid.T) {
	person := drawPerson(t, m)
	// Before the page loads: without an answer from Tailscale that takes long.
	closable := slices.ContainsFunc(m.places(), func(p place) bool {
		level, ok := m.levelOf(p)

		return ok && m.mayAnswer(person, level)
	})
	status, body := m.get(person, "/")

	if !m.mayLookAt(person, nil) {
		require.Equal(t, http.StatusForbidden, status)
		require.NotContains(t, body, "Close now")

		return
	}

	require.Equal(t, http.StatusOK, status, body)

	for _, a := range m.asked {
		require.Equal(t, a.now() == access.StateWaiting && m.mayAnswer(person, a.level),
			strings.Contains(body, `href="/r/`+string(a.id)+`"`), "%#v", a)
	}

	if m.cannot(http.MethodGet) {
		require.NotContains(t, body, "Close now")
		require.Equal(t, closable || m.isUnknown(), strings.Contains(body, "cannot read"), "it cannot know")

		return
	}

	require.Equal(t, m.isUnknown(), strings.Contains(body, "cannot read"), "it cannot know of all")

	var want, got []string

	for _, p := range m.places() {
		if _, on := m.isOn(p); !on {
			continue
		}

		level, ok := m.levelOf(p)
		if !ok {
			m.reached["open, but a restart forgot its level"]++

			continue
		}

		if m.mayAnswer(person, level) {
			want = append(want, string(level)+" "+string(m.tailnet.Peers[p.device].ID)+" "+string(p.attr))

			if _, offered := m.rights[p.device].request[level]; !offered {
				m.reached["listed without an offer"]++
			}
		}
	}

	for _, row := range closeRE.FindAllStringSubmatch(body, -1) {
		got = append(got, strings.Join(row[1:], " "))
	}

	require.ElementsMatch(t, want, got)
	require.Len(t, untilRE.FindAllString(body, -1), len(want))
}

// look asks for the state of a request, also from devices it is not of.
func (m *model) look(t *rapid.T) {
	a, device := drawAsked(t, m), drawDevice(t, m)
	if rapid.Bool().Draw(t, "its own") {
		device = a.device
	}

	busy := a.now() == access.StateWaiting && device == a.device && m.waiting(device) >= 16

	status, body := m.agent(t, device, http.MethodGet, "/v1/requests/"+string(a.id), "wait_for_access",
		map[string]any{"id": a.id, "wait": "1ns"})
	if busy && status == http.StatusTooManyRequests {
		// Over MCP a look is a wait too.
		return
	}

	m.isAnswer(t, a, a.now(), device, status, body)
}

func (m *model) isAnswer(t *rapid.T, a *asked, state access.State, device, status int, body string) {
	require.NotContains(t, body, secret)

	if device != a.device {
		require.Contains(t, []int{http.StatusNotFound, http.StatusForbidden}, status, body)

		return
	}

	if status == http.StatusForbidden {
		r := m.rights[device]
		require.Zero(t, len(r.request)+len(r.approve), "a device with a good grant sees its requests")

		return
	}

	var got api.Request

	require.Equal(t, http.StatusOK, status, body)
	require.NoError(t, json.Unmarshal([]byte(body), &got))
	require.Equal(t, state, got.State)
	require.Equal(t, a.level, got.Level)
	require.Equal(t, a.id, got.ID)
	require.True(t, state != access.StateOpen || a.until.Equal(got.Until), "%s, not %s", got.Until, a.until)
}

// waiting counts the calls of a device that wait.
func (m *model) waiting(device int) int {
	n := 0

	for _, w := range m.waiters {
		if w.asked.device == device {
			n++
		}
	}

	return n
}

// wait starts calls that end when somebody answers.
func (m *model) wait(t *rapid.T) {
	a := drawAsked(t, m)
	if r := m.rights[a.device]; a.now() != access.StateWaiting || len(r.request)+len(r.approve) == 0 {
		t.Skip("nothing to wait for")
	}

	patience := rapid.SampledFrom([]time.Duration{time.Minute, time.Hour, 12 * time.Hour}).Draw(t, "patience")

	for range rapid.SampledFrom([]int{1, 1, 5, 15}).Draw(t, "calls") {
		waiting := m.waiting(a.device)
		w := &waiter{asked: a, until: time.Now().Add(patience), done: make(chan struct{})}
		r := m.request(m.ctx, a.device, http.MethodGet, "/v1/requests/"+string(a.id)+"?wait="+patience.String(), "", "")
		h := m.h.API

		go func() {
			defer close(w.done)

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			w.code, w.body, w.at = rec.Code, rec.Body.String(), time.Now()
		}()

		synctest.Wait()

		if waiting < 16 {
			m.waiters = append(m.waiters, w)

			continue
		}

		m.reached["too many wait"]++

		<-w.done
		require.Equal(t, http.StatusTooManyRequests, w.code, w.body)
	}
}

// watch leaves a page open.
func (m *model) watch(t *rapid.T) {
	if len(m.watches) >= 4 || m.broken["lose GET"] {
		t.Skip("enough, or it takes too long")
	}

	w := &watch{person: drawPerson(t, m), path: "/", sink: &sink{header: http.Header{}}}
	events := "/events"

	if len(m.asked) > 0 && rapid.Bool().Draw(t, "one request") {
		w.asked = drawAsked(t, m)
		w.path += "r/" + string(w.asked.id)
		events = w.path + events
	} else {
		w.open, w.outside = rapid.Bool().Draw(t, "what is open"), m.outside
	}

	m.follow(t, w, events)
}

// follow connects an open page to its stream, if the person may see it.
func (m *model) follow(t *rapid.T, w *watch, events string) {
	if !m.mayLookAt(w.person, w.asked) {
		status, _ := m.get(w.person, events)
		require.Equal(t, http.StatusForbidden, status)

		return
	}

	var connect string

	connect, w.shows = m.load(t, w)

	var ctx context.Context

	ctx, w.leave = context.WithCancel(m.ctx)
	r := m.request(ctx, w.person, http.MethodGet, connect, "", "")
	h := m.h.Page

	go func() {
		defer w.sink.end()

		h.ServeHTTP(w.sink, r)
	}()

	m.watches = append(m.watches, w)
}

// watchOpen looks at the list of what is open while something there ends, and
// tsjit has little or no reason to look itself.
func (m *model) watchOpen(t *rapid.T) {
	p, _ := drawOpen(t, m)
	attr, on := m.isOn(p)
	level, known := m.levelOf(p)

	if !on || !known {
		t.Skip("nobody can see it")
	}

	person := drawAnswerer(t, m, level)
	what := rapid.SampledFrom([]string{"removed", "over", "not closed"}).Draw(t, "ends")

	if what == "over" && attr.Expiry.IsZero() {
		t.Skip("it has no end")
	}

	m.leave()
	m.repairTailscale(t)
	m.follow(t, &watch{person: person, path: "/", open: true, outside: m.outside, sink: &sink{header: http.Header{}}}, "/events")

	// The stream reads the list before anything ends.
	m.hear(t)

	if len(m.watches) == 0 {
		return
	}

	m.reached["watched: "+what]++

	switch what {
	case "removed":
		m.removeAt(p)
		pass(t, 6*time.Minute, 5)
	case "over":
		time.Sleep(time.Until(attr.Expiry)) //nolint:forbidigo // synctest's clock
	default:
		for _, method := range []string{http.MethodGet, http.MethodDelete} {
			m.broken[method] = true
			m.tail.Refuse(method, tailscaletest.PlanRefusal)
		}

		m.elsewhere()
		m.closeAs(t, p, person)
	}

	m.settle(t)
}

// leave closes every open page.
func (m *model) leave() {
	for _, w := range m.watches {
		w.leave()
	}

	m.watches = nil
}

// load gets a page as it is now: its stream and what that replaces.
func (m *model) load(t *rapid.T, w *watch) (string, string) {
	status, body := m.get(w.person, w.path)
	require.Equal(t, http.StatusOK, status, body)

	live := liveRE.FindStringSubmatch(body)
	require.NotNil(t, live, body)

	parts := slices.DeleteFunc(partRE.FindAllString(live[2], -1), w.ignores)
	require.Len(t, parts, 1, body)

	return html.UnescapeString(live[1]), ordered(parts[0])
}

// ignores reports whether a part of the page is not the one that it watches.
func (w *watch) ignores(part string) bool {
	return w.asked == nil && w.open != strings.Contains(part, `id="open"`)
}

// elsewhere notes that Tailscale changed without tsjit.
func (m *model) elsewhere() { m.outside, m.then = m.outside+1, time.Now() }

// told notes that tsjit changed something itself. Its open lists ask Tailscale
// then, and also see what happened there without it.
func (m *model) told() {
	for _, w := range m.watches {
		w.outside = m.outside
	}

	m.reached["told"]++
}

// knows reports whether an open page must be up to date.
func (m *model) knows(w *watch) bool {
	if time.Since(m.then) > reread {
		w.outside = m.outside
	}

	return m.mayLookAt(w.person, w.asked) && (!w.open || w.outside == m.outside)
}

// ordered sorts the requests of a list. Two that came at the same moment, which
// only this clock has, are in any order.
func ordered(shows string) string {
	// A browser reads any line break as this one.
	shows = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(shows)

	cards := strings.Split(shows, "</a>")
	for i := range cards {
		cards[i] = strings.TrimPrefix(cards[i], `<section hx-swap-oob="true" id="waiting"><div aria-live="polite"><h1>Waiting for you</h1>`)
	}

	slices.Sort(cards)

	return strings.Join(cards, "</a>")
}

// events reads server-sent events as a browser does: any line break counts.
func events(stream string) []string {
	var (
		all  []string
		data []string
	)

	for line := range strings.SplitSeq(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(stream), "\n") {
		value, isData := strings.CutPrefix(line, "data: ")

		switch {
		case isData:
			data = append(data, value)
		case line == "" && data != nil:
			all, data = append(all, strings.Join(data, "\n")), nil
		}
	}

	return all
}

// hear takes in what the streams sent. Nobody hears of anything without the
// right to it, and a stream ends only for that.
func (m *model) hear(t *rapid.T) {
	synctest.Wait()

	m.watches = slices.DeleteFunc(m.watches, func(w *watch) bool {
		text, last, ended := w.sink.take()
		if news := events(text); len(news) > 0 {
			m.reached["heard"]++

			// A list of what is open that Tailscale held up may still come.
			lists := !slices.ContainsFunc(news, func(s string) bool { return !strings.Contains(s, `id="open"`) })
			until := w.lost
			if lists {
				until = until.Add(hold)
			}

			late := !w.lost.IsZero() && !last.After(until)
			require.True(t, late || m.mayLookAt(w.person, w.asked), "%s heard of it without a right", m.tailnet.Peers[w.person].Name)

			if news = slices.DeleteFunc(news, w.ignores); len(news) > 0 {
				w.shows = ordered(news[len(news)-1])
				require.NotContains(t, w.shows, "<script>")
			}
		}

		if ended {
			m.reached["stream ended"]++

			require.False(t, w.lost.IsZero(), "a stream ended")
		}

		return ended
	})
}

// settle gives the open pages the time to notice everything.
func (m *model) settle(t *rapid.T) {
	if len(m.watches) == 0 {
		t.Skip("no page is open")
	}

	if m.broken["lose GET"] {
		t.Skip("no page to compare with")
	}

	was := make([]string, len(m.watches))
	watches := slices.Clone(m.watches)

	for i, w := range watches {
		if m.mayLookAt(w.person, w.asked) {
			_, was[i] = m.load(t, w)
		}
	}

	time.Sleep(refresh) //nolint:forbidigo // synctest's clock
	m.hear(t)

	m.stale = false

	for i, w := range watches {
		open := slices.Contains(m.watches, w)
		if !m.mayLookAt(w.person, w.asked) {
			require.False(t, open, "the stream goes on without a right")

			continue
		}

		if !open || !m.knows(w) {
			continue
		}

		m.reached["watched"]++

		_, now := m.load(t, w)
		if w.shows != now {
			// Time may have changed it, even more than once, a moment ago.
			require.NotEqual(t, was[i], now, "nothing changed, but the page is old")

			m.stale = true
		}
	}

	m.seen = time.Now()
}

// breakTailscale breaks one thing in the API, or repairs it.
func (m *model) breakTailscale(t *rapid.T) {
	what := rapid.SampledFrom([]string{
		http.MethodPost, http.MethodGet, http.MethodDelete, "forget", "endless",
		"lose POST", "lose GET", "lose DELETE",
	}).Draw(t, "what")
	m.release()
	m.broken[what] = !m.broken[what]
	m.elsewhere()

	switch method, lose := strings.CutPrefix(what, "lose "); {
	case what == "forget":
		m.tail.Forget(m.broken[what])
	case what == "endless":
		m.tail.Endless(m.broken[what])
	case lose:
		m.tail.Lose(method, m.broken[what])
	default:
		message := ""
		if m.broken[what] {
			message = tailscaletest.PlanRefusal
		}

		m.tail.Refuse(what, message)
	}
}

// unknown has the local node not know who a device is, or know it again.
func (m *model) unknown(t *rapid.T) {
	device := drawDevice(t, m)
	m.reached["unknown"]++

	err := errors.New("no match for IP:port")
	if m.tailnet.Peers[device].Err != nil {
		err = nil
	}

	m.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[device].Err = err })
	m.grant(t, device)
	m.index(t)
}

// isUnknown reports whether a device is there that nobody knows.
func (m *model) isUnknown() bool {
	return slices.ContainsFunc(m.tailnet.Peers, func(p tailscaletest.Peer) bool { return p.Addr != "" && p.Err != nil })
}

// release notes that reads may work from now on.
func (m *model) release() {
	if m.broken["lose GET"] {
		m.held = time.Now().Add(hold)
	}
}

func (m *model) repairTailscale(*rapid.T) {
	m.release()

	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		m.tail.Refuse(method, "")
		m.tail.Lose(method, false)
	}

	m.tail.Forget(false)
	m.tail.Endless(false)
	clear(m.broken)
	m.elsewhere()
}

func pass(t *rapid.T, unit time.Duration, most int) {
	time.Sleep(time.Duration(rapid.IntRange(1, most).Draw(t, "time")) * unit) //nolint:forbidigo // synctest's clock
}

// edge waits until just before, at or just after the end of something.
func (m *model) edge(t *rapid.T) {
	a := drawAsked(t, m)

	d := time.Until(a.until) + rapid.SampledFrom([]time.Duration{-1, 0, 1}).Draw(t, "past the end")
	if d <= 0 {
		t.Skip("in the past")
	}

	m.reached["edge"]++

	time.Sleep(d) //nolint:forbidigo // synctest's clock
}

// forget drops what tsjit may drop too: a day after it was over.
func (m *model) forget() {
	old := func(a *asked) bool { return a != nil && time.Since(a.until) > 24*time.Hour }
	m.asked = slices.DeleteFunc(m.asked, old)
	m.watches = slices.DeleteFunc(m.watches, func(w *watch) bool { return old(w.asked) })
}

// check holds after every step: open is exactly what a person opened, with
// the end that they chose, and everybody who listens knows it.
func (m *model) check(t *rapid.T) {
	m.forget()

	for _, p := range m.places() {
		attr, on := m.isOn(p)
		end, approved := m.approved[p]

		if approved && !end.IsZero() && !time.Now().Before(end) {
			delete(m.approved, p)

			approved = false
		}

		if m.suspect[p] {
			if !on {
				delete(m.suspect, p)
			}

			continue
		}

		require.Equal(t, approved, on, "%s on %s", p.attr, m.tailnet.Peers[p.device].Name)

		if on {
			require.True(t, end.Equal(attr.Expiry))
			require.LessOrEqual(t, time.Until(attr.Expiry), 12*time.Hour)
		}
	}

	if !m.seen.Equal(time.Now()) {
		m.stale, m.seen = true, time.Now()
	}

	m.hear(t)

	// While reads are lost, to load a page takes long enough to change it.
	if !m.stale && !m.broken["lose GET"] {
		for _, w := range m.watches {
			if m.knows(w) && (!w.open || !time.Now().Before(m.held)) {
				m.reached["live"]++

				_, now := m.load(t, w)
				if w.open && strings.Contains(now, "Close now") {
					m.reached["live and open"]++
				}

				require.Equal(t, now, w.shows, "a change did not reach an open page")
			}
		}
	}

	m.waiters = slices.DeleteFunc(m.waiters, func(w *waiter) bool {
		over := w.asked.now() != access.StateWaiting || !time.Now().Before(w.until)

		select {
		case <-w.done:
			require.True(t, over, "the wait ended with %d %s", w.code, w.body)

			state := w.asked.now()
			if left := w.asked.left(); w.until.Before(left) {
				m.reached["patience ended first"]++
				state = access.StateWaiting
			} else if w.until.Equal(left) && left.Equal(w.asked.answered) && strings.Contains(w.body, `"state":"waiting"`) {
				// An approval and its undo that both hang take exactly the
				// shortest patience. If the request ran out in between, the
				// wait may tell either state.
				m.reached["patience ended with the answer"]++
				state = access.StateWaiting
			}

			m.reached["waited"]++
			m.isAnswer(t, w.asked, state, w.asked.device, w.code, w.body)
		default:
			require.False(t, over, "still waits for %#v", w.asked)
		}

		return over
	})

	m.log.mu.Lock()
	defer m.log.mu.Unlock()

	require.NotContains(t, m.log.buf.String(), secret, "the reason is in the log")
	m.log.buf.Reset()
}

var only = flag.String("steps", "", "groups of steps for the model, such as time,crash; without it, all")

// steps are what can happen. A group runs alone with -steps, and always with
// the answers, since nothing happens without them.
func (m *model) steps(t *testing.T) map[string]func(*rapid.T) {
	type step struct {
		name   string
		weight int
		do     func(*rapid.T)
	}

	groups := map[string][]step{
		"answers": {
			{"ask", 3, m.ask},
			{"approve", 3, m.approve},
			{"open", 1, func(t *rapid.T) { m.open(t, drawPerson(t, m), drawAsked(t, m)) }},
			{"deny", 1, m.deny},
			{"close", 1, m.close},
		},
		"together": {{"together", 2, m.together}},
		"wrong":    {{"wrong", 1, m.wrong}},
		"policy": {
			{"grant", 1, func(t *rapid.T) { m.grant(t, drawDevice(t, m)) }},
			{"take back", 1, m.takeBack},
			{"unknown", 1, m.unknown},
		},
		"trouble": {
			{"break", 1, m.breakTailscale},
			{"repair", 2, m.repairTailscale},
			{"half open", 1, m.halfOpen},
			{"mute", 1, func(*rapid.T) { m.mute = !m.mute }},
		},
		"outside": {
			{"remove", 1, m.remove},
			{"by hand", 1, m.setByHand},
			{"move", 1, m.move},
			{"leaves", 1, m.leaves},
		},
		"crash": {
			{"crash", 1, m.crash},
			{"restart", 1, func(t *rapid.T) { m.start(t) }},
		},
		"look": {
			{"index", 1, m.index},
			{"look", 1, m.look},
			{"levels", 1, m.levelsNow},
			{"wait", 1, m.wait},
			{"watch", 2, m.watch},
			{"settle", 1, m.settle},
			{"watch open", 2, m.watchOpen},
		},
		"time": {
			{"wait moments", 1, func(t *rapid.T) { pass(t, 700*time.Millisecond, 30) }},
			{"wait minutes", 1, func(t *rapid.T) { pass(t, time.Minute, 60) }},
			{"wait hours", 1, func(t *rapid.T) {
				// Hours of looking for changes cost real time.
				m.leave()
				pass(t, time.Hour, 13)
			}},
			{"edge", 1, m.edge},
		},
	}

	names := slices.Collect(maps.Keys(groups))
	if *only != "" {
		names = append(strings.Split(*only, ","), "answers")
	}

	steps := map[string]func(*rapid.T){"": m.check}

	for _, name := range names {
		require.Contains(t, groups, name)

		for _, s := range groups[name] {
			for i := range s.weight {
				steps[strings.TrimSpace(s.name+strings.Repeat(" again", i))] = s.do
			}
		}
	}

	return steps
}

// Whatever people, agents, the policy, Tailscale and time do, and in any
// order: nothing opens without a right, and nothing stays open too long.
func TestNothingOpensWithoutARight(t *testing.T) {
	reached := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newModel(rt, reached)
			defer func() { m.stop() }()

			for device := range m.rights {
				m.grant(rt, device)
			}

			rt.Repeat(m.steps(t))
		})
	})

	t.Log("reached:", reached)
}

// line carries the calls of one tsjit to Tailscale, until that tsjit crashes.
type line struct {
	to http.RoundTripper

	mu sync.Mutex
	// crashes means that tsjit ends when left is used up. Each call uses one
	// before Tailscale has it, and one after.
	crashes bool
	left    int
	// late keeps the call that was on its way at the end.
	late   bool
	onWay  *http.Request
	isDead bool
	// calls are the ones that Tailscale did after crashes was set.
	calls []string
}

var errCrashed = errors.New("this tsjit is no more")

// step uses up one step. It reports whether tsjit ends here, or has ended.
func (l *line) step() (bool, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	ends := l.crashes && l.left == 0
	l.isDead = l.isDead || ends
	l.left--

	return ends, l.isDead
}

func (l *line) RoundTrip(r *http.Request) (*http.Response, error) {
	if ends, isDead := l.step(); isDead {
		if ends && l.late {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}

			l.onWay = r.Clone(context.Background())
			l.onWay.Body = io.NopCloser(bytes.NewReader(b))
		}

		return nil, errCrashed
	}

	resp, err := l.to.RoundTrip(r)

	if l.crashes {
		l.calls = append(l.calls, r.Method)
	}

	if _, isDead := l.step(); isDead {
		return nil, errCrashed
	}

	return resp, err
}

// crash ends tsjit at some point of an approval or a close. What Tailscale has
// then is what a person chose, or what it was before.
func (m *model) crash(t *rapid.T) {
	closes := rapid.IntRange(0, 2).Draw(t, "in a close") == 0

	var (
		p      place
		length time.Duration
		run    func()
		// works means that the first call does it all.
		works = !slices.Contains(slices.Collect(maps.Values(m.broken)), true)
	)

	if closes {
		var open bool
		if p, open = drawOpen(t, m); !open {
			t.Skip("nothing is open")
		}

		level, ok := m.levelOf(p)
		person := drawAnswerer(t, m, level)

		if !ok || !m.mayAnswer(person, level) {
			t.Skip("nobody closes this")
		}

		run = func() { m.post(person, "/close", m.closeForm(p)) }
	} else {
		a := drawAsked(t, m)
		person := drawAnswerer(t, m, a.level)
		offer, offered := m.rights[a.device].request[a.level]

		if a.now() != access.StateWaiting || !offered || !m.mayAnswer(person, a.level) || person == a.device || a.addr != m.tailnet.Peers[a.device].Addr {
			t.Skip("nobody approves this")
		}

		p = place{a.device, offer.Attr}
		length = min(30*time.Minute, time.Duration(offer.Max))

		run = func() {
			m.post(person, "/r/"+string(a.id), url.Values{"for": {length.String()}, "offer": {offer.Digest()}})
		}
	}

	was, wasOn := m.isOn(p)
	start := time.Now()
	// The steps are of the answer, not of a list that asks Tailscale too.
	m.leave()
	synctest.Wait()

	l := m.line
	l.left, l.late, l.crashes = rapid.IntRange(0, 7).Draw(t, "crashes after"), rapid.Bool().Draw(t, "late"), true

	run()

	attr, on := m.isOn(p)
	// What Tailscale has, if anything, must be one of these two.
	chosen := func(attr tailscaletest.Attribute) bool {
		return attr == was && wasOn || !closes && (m.broken["endless"] && attr.Expiry.IsZero() ||
			!attr.Expiry.After(start.Add(length)) && attr.Expiry.After(start.Add(length-2*time.Second)))
	}

	require.True(t, !on || chosen(attr), "a crash left what nobody chose: %+v", attr)

	if works && len(l.calls) > 0 {
		require.Equal(t, !closes, on, "one call is all it takes: %v", l.calls)
	}

	m.reached[fmt.Sprintf("crashed after %v late=%t on=%t", l.calls, l.onWay != nil, on)]++
	m.start(t)
	m.took(p)

	if l.onWay != nil {
		m.arrive(t, p, l.onWay, chosen)
	}
}

// arrive has Tailscale do a call of a tsjit that is gone, now or after somebody
// asked the new one.
func (m *model) arrive(t *rapid.T, p place, call *http.Request, chosen func(tailscaletest.Attribute) bool) {
	if rapid.Bool().Draw(t, "somebody asks first") {
		m.ask(t)
	}

	pass(t, time.Second, 60)
	m.tail.ServeHTTP(httptest.NewRecorder(), call)

	if attr, on := m.isOn(p); on {
		require.True(t, chosen(attr), "a late call left what nobody chose: %+v", attr)
	}

	m.took(p)
}

// took makes what Tailscale has the truth, after a crash.
func (m *model) took(p place) {
	delete(m.approved, p)
	delete(m.suspect, p)

	if attr, on := m.isOn(p); on {
		m.approved[p] = attr.Expiry
	}
}

// setByHand sets an attribute in the admin console, also without an end.
func (m *model) setByHand(t *rapid.T) {
	p, _ := drawOpen(t, m)
	if m.tailnet.Peers[p.device].Addr == "" {
		t.Skip("it has left")
	}

	attr := tailscaletest.Attribute{Value: true}

	if rapid.Bool().Draw(t, "with an end") {
		attr.Expiry = time.Now().Add(time.Duration(rapid.IntRange(1, 12*60).Draw(t, "minutes")) * time.Minute)
	}

	m.reached["set by hand"]++
	m.tail.Set(m.tailnet.Peers[p.device].ID, string(p.attr), attr)
	m.approved[p] = attr.Expiry
	delete(m.suspect, p)
	m.elsewhere()
}

// move gives a device another address, or swaps it with another device.
func (m *model) move(t *rapid.T) {
	device, other := drawDevice(t, m), drawDevice(t, m)

	m.tailnet.Update(func(n *tailscaletest.Tailnet) {
		if a, b := &n.Peers[device], &n.Peers[other]; a.Addr == "" || b.Addr == "" {
			return
		} else if device != other {
			a.Addr, b.Addr = b.Addr, a.Addr
		} else {
			m.moves++
			a.Addr = fmt.Sprintf("100.64.1.%d", m.moves)
		}
	})

	// The browser has to connect again.
	m.leave()
	m.reached["moved"]++
}

// leaves takes a device out of the tailnet. It comes back as a new one with the
// same name and address.
func (m *model) leaves(t *rapid.T) {
	device := drawDevice(t, m)
	if m.tailnet.Peers[device].Addr == "" || len(m.rights) > 9 {
		t.Skip("it has left, or enough did")
	}

	again := m.tailnet.Peers[device]
	again.Err = nil
	m.moves++
	again.ID = tailcfg.StableNodeID(fmt.Sprintf("%s%d", again.ID, m.moves))

	m.leave()
	m.give(device, rights{})
	m.tail.Leave(m.tailnet.Peers[device].ID)
	m.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[device].Addr = ""
		n.Peers = append(n.Peers, again)
	})
	m.rights = append(m.rights, rights{})

	for _, attr := range attrs {
		delete(m.approved, place{device, attr})
		delete(m.suspect, place{device, attr})
	}

	m.grant(t, len(m.rights)-1)
	m.reached["left"]++
}

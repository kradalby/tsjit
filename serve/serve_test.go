package serve

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/api"
	"github.com/kradalby/tsjit/policy"
	"github.com/kradalby/tsjit/tailscaletest"
)

const host = "tsjit." + tailscaletest.Domain

type quiet struct{}

func (quiet) Notify(context.Context, access.Request) error { return nil }

// rights are what the policy grants a device in the model.
type rights struct {
	request map[access.Level]access.Duration
	approve []access.Level
}

// slot is one thing that can be open.
type slot struct {
	device int
	level  access.Level
}

type asked struct {
	slot

	id    access.RequestID
	state access.State
	until time.Time
	by    tailcfg.UserID
}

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

// model drives the real handlers and says what they must do. It knows the
// rules, not the code: what is open is read from the fake Tailscale.
type model struct {
	tailnet *tailscaletest.Tailnet
	tail    *tailscaletest.API
	h       *Handlers

	rights []rights
	asked  []*asked
	// approved holds the end of what a person opened.
	approved map[slot]time.Time
	// suspect is what the page called maybe open.
	suspect map[slot]bool
	broken  map[string]bool
	reached map[string]int
}

var attrs = map[access.Level]access.Attribute{"deploy": "custom:jitDeploy", "elevated": "custom:jitElevated"}

func newModel(t require.TestingT, reached map[string]int) *model {
	m := &model{
		tail: &tailscaletest.API{},
		tailnet: &tailscaletest.Tailnet{Peers: []tailscaletest.Peer{
			{Addr: "100.64.0.1", ID: "nBox", Name: "box", Tags: []string{"tag:dev"}},
			{Addr: "100.64.0.2", ID: "nServer", Name: "server", Tags: []string{"tag:dev"}},
			// Ada's laptop can ask and answer, but not both for one request.
			{Addr: "100.64.0.3", ID: "nLaptop", Name: "laptop", UserID: 1, User: "Ada"},
			{Addr: "100.64.0.4", ID: "nPhone", Name: "phone", UserID: 1, User: "Ada"},
			{Addr: "100.64.0.5", ID: "nTablet", Name: "tablet", UserID: 2, User: "Grace"},
		}},
		approved: map[slot]time.Time{}, suspect: map[slot]bool{}, broken: map[string]bool{}, reached: reached,
	}
	m.rights = make([]rights, len(m.tailnet.Peers))
	m.start(t)

	return m
}

// start is also a restart: only Tailscale remembers.
func (m *model) start(t require.TestingT) {
	log := slog.New(slog.DiscardHandler)

	reader, err := policy.NewReader(m.tailnet, log)
	require.NoError(t, err)

	attributes, err := access.NewTailscale(access.TailscaleConfig{HTTP: m.tail.Client()})
	require.NoError(t, err)

	store, err := access.New(access.Config{
		Attributes: attributes, Rights: reader, Notifier: quiet{}, Registerer: prometheus.NewRegistry(), Log: log,
	})
	require.NoError(t, err)

	m.h, err = NewHandlers(store, reader, "https://"+host, "https://"+host+":8443", log)
	require.NoError(t, err)

	m.asked = nil
}

func (m *model) call(h http.Handler, from int, method, path, contentType, body string) (int, string) {
	r := httptest.NewRequestWithContext(context.Background(), method, "https://"+host+path, strings.NewReader(body))
	r.RemoteAddr = m.tailnet.Peers[from].Addr + ":4711"
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Sec-Fetch-Site", "same-origin")

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	return w.Code, w.Body.String()
}

func (m *model) post(from int, path string, form url.Values) (int, string) {
	return m.call(m.h.Page, from, http.MethodPost, path, "application/x-www-form-urlencoded", form.Encode())
}

func (m *model) isSet(s slot) (tailscaletest.Attribute, bool) {
	return m.tail.Attribute(m.tailnet.Peers[s.device].ID, string(attrs[s.level]))
}

func (m *model) mayAnswer(person int, l access.Level) bool {
	return len(m.tailnet.Peers[person].Tags) == 0 && slices.Contains(m.rights[person].approve, l)
}

// live is the request that a new ask for a slot must return.
func (m *model) live(s slot) *asked {
	i := slices.IndexFunc(m.asked, func(a *asked) bool {
		return a.slot == s && (a.now() == access.StateWaiting || a.now() == access.StateDenied && time.Now().Before(a.until))
	})
	if i < 0 {
		return nil
	}

	return m.asked[i]
}

func (m *model) endOpen(s slot) {
	for _, a := range m.asked {
		if a.slot == s && a.now() == access.StateOpen {
			a.state, a.until = access.StateEnded, time.Now()
		}
	}
}

func drawDevice(t *rapid.T, m *model) int {
	return rapid.IntRange(0, len(m.rights)-1).Draw(t, "device")
}

func drawLevel(t *rapid.T) access.Level {
	return rapid.SampledFrom([]access.Level{"deploy", "elevated"}).Draw(t, "level")
}

func drawAsked(t *rapid.T, m *model) *asked {
	if len(m.asked) == 0 {
		t.Skip("nothing was asked")
	}

	// The last ones are the ones that still take an answer.
	return m.asked[len(m.asked)-1-rapid.IntRange(0, len(m.asked)-1).Draw(t, "back")]
}

// grant gives a device other rights, or a grant that is malformed.
func (m *model) grant(t *rapid.T, device int) {
	r := rights{request: map[access.Level]access.Duration{}}

	var values []tailcfg.RawMessage

	for _, l := range []access.Level{"deploy", "elevated"} {
		if rapid.IntRange(0, 3).Draw(t, "offer "+string(l)) > 0 {
			longest := rapid.SampledFrom([]string{"20m", "2h", "8h", "12h"}).Draw(t, "max")
			require.NoError(t, new(access.Duration).UnmarshalText([]byte(longest)))

			d, _ := time.ParseDuration(longest)
			r.request[l] = access.Duration(d)
			values = append(values, tailcfg.RawMessage(fmt.Sprintf(
				`{"request":{%q:{"attr":%q,"opens":"Things","max":%q}}}`, l, attrs[l], longest)))
		}

		if rapid.IntRange(0, 3).Draw(t, "approve "+string(l)) > 0 {
			r.approve = append(r.approve, l)
			values = append(values, tailcfg.RawMessage(fmt.Sprintf(`{"approve":[%q]}`, l)))
		}
	}

	if rapid.IntRange(0, 9).Draw(t, "malformed") == 0 {
		r = rights{}
		values = append(values, `{"approve":["deploy"],"only_on":"Monday"}`)
	}

	m.rights[device] = r
	m.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[device].Caps = tailcfg.PeerCapMap{policy.Cap: values}
	})
}

func (m *model) ask(t *rapid.T) {
	s := slot{drawDevice(t, m), drawLevel(t)}
	status, body := m.call(m.h.API, s.device, http.MethodPost, "/v1/requests", "application/json",
		fmt.Sprintf(`{"level":%q,"reason":"Because"}`, s.level))

	if _, ok := m.rights[s.device].request[s.level]; !ok {
		require.Equal(t, http.StatusForbidden, status, body)

		return
	}

	live := m.live(s)

	switch {
	case live != nil && live.state == access.StateDenied:
		require.Equal(t, http.StatusConflict, status, body)

		return
	case live == nil && m.broken[http.MethodGet]:
		require.Equal(t, http.StatusBadGateway, status, body)

		return
	}

	require.Equal(t, http.StatusOK, status, body)

	var got api.Request
	require.NoError(t, json.Unmarshal([]byte(body), &got))

	if live != nil {
		require.Equal(t, live.id, got.ID, "one request at a time")

		return
	}

	if _, on := m.isSet(s); on {
		m.reached["asked while open"]++

		require.Equal(t, access.StateOpen, got.State)

		return
	}

	require.Equal(t, access.StateWaiting, got.State)
	m.endOpen(s)
	m.asked = append(m.asked, &asked{slot: s, id: got.ID, state: got.State, until: time.Now().Add(12 * time.Hour)})
}

func (m *model) approve(t *rapid.T) {
	a, person := drawAsked(t, m), drawDevice(t, m)
	wait := rapid.SampledFrom([]string{"30m", "2h", "8h", "20m", "12h", "13h"}).Draw(t, "for")
	length, err := time.ParseDuration(wait)
	require.NoError(t, err)

	user := m.tailnet.Peers[person].UserID
	sameMind := a.now() == access.StateWaiting
	changedMind := a.now() == access.StateDenied && a.by == user && time.Now().Before(a.until)
	longest, offered := m.rights[a.device].request[a.level]
	button := access.Duration(length) <= longest && slices.Contains([]string{"30m", "2h", "8h"}, wait) ||
		wait == "20m" && access.Duration(length) == longest
	may := m.mayAnswer(person, a.level) && person != a.device && offered && button && (sameMind || changedMind)
	healthy := !m.broken[http.MethodPost] && !m.broken[http.MethodGet] && !m.broken["forget"] && !m.broken["endless"]

	status, body := m.post(person, "/r/"+string(a.id), url.Values{
		"for": {wait}, "offer": {access.Offer{Attr: attrs[a.level], Opens: "Things"}.Digest()},
	})

	switch {
	case !may:
		require.NotEqual(t, http.StatusSeeOther, status, "approved without a right")
		require.NotEqual(t, http.StatusBadGateway, status, "Tailscale was asked without a right")

		if person == a.device && m.mayAnswer(person, a.level) && sameMind {
			m.reached["own request refused"]++
		}
	case healthy:
		require.Equal(t, http.StatusSeeOther, status, body)

		if changedMind {
			m.reached["changed their mind"]++
		}

		m.reached["approved"]++
		a.state, a.by, a.until = access.StateOpen, user, time.Now().Add(length)
		m.approved[a.slot] = a.until
		delete(m.suspect, a.slot)
	default:
		require.Equal(t, http.StatusBadGateway, status, body)

		if strings.Contains(body, "Nothing was opened") {
			m.reached["failed closed"]++

			_, on := m.isSet(a.slot)
			require.False(t, on, "the page says that nothing was opened")

			return
		}

		m.reached["maybe open"]++

		require.Contains(t, body, "may be open")
		require.True(t, m.broken[http.MethodDelete], "the undo works")

		m.suspect[a.slot] = true
	}
}

func (m *model) deny(t *rapid.T) {
	a, person := drawAsked(t, m), drawDevice(t, m)
	may := m.mayAnswer(person, a.level) && person != a.device && a.now() == access.StateWaiting

	status, body := m.post(person, "/r/"+string(a.id), url.Values{"answer": {"deny"}})
	require.Equal(t, may, status == http.StatusSeeOther, "%d %s", status, body)

	if may {
		m.reached["denied"]++
		a.state, a.by, a.until = access.StateDenied, m.tailnet.Peers[person].UserID, time.Now().Add(time.Hour)
	}
}

func (m *model) close(t *rapid.T) {
	person := rapid.IntRange(0, len(m.rights)-1).Draw(t, "person")

	var s slot
	if len(m.asked) > 0 && rapid.Bool().Draw(t, "asked for") {
		s = drawAsked(t, m).slot
	} else {
		s = slot{drawDevice(t, m), drawLevel(t)}
	}

	_, offered := m.rights[s.device].request[s.level]
	may := m.mayAnswer(person, s.level) && offered && !m.broken[http.MethodDelete]

	status, body := m.post(person, "/close", url.Values{
		"device": {string(m.tailnet.Peers[s.device].ID)}, "level": {string(s.level)},
	})
	require.Equal(t, may, status == http.StatusSeeOther, "%d %s", status, body)

	if may {
		if _, ok := m.approved[s]; ok {
			m.reached["closed"]++
		}

		m.endOpen(s)
		delete(m.approved, s)
		delete(m.suspect, s)

		_, on := m.isSet(s)
		require.False(t, on, "closed, but still set")
	}
}

// look asks for the state of a request, also from devices it is not of.
func (m *model) look(t *rapid.T) {
	a, device := drawAsked(t, m), drawDevice(t, m)
	if time.Since(a.until) > 24*time.Hour {
		t.Skip("may be forgotten")
	}

	status, body := m.call(m.h.API, device, http.MethodGet, "/v1/requests/"+string(a.id), "", "")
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
	require.Equal(t, a.now(), got.State)
}

// breakTailscale breaks one thing in the API, or repairs it.
func (m *model) breakTailscale(t *rapid.T) {
	what := rapid.SampledFrom([]string{
		http.MethodPost, http.MethodGet, http.MethodDelete, "forget", "endless",
	}).Draw(t, "what")
	m.broken[what] = !m.broken[what]

	switch what {
	case "forget":
		m.tail.Forget(m.broken[what])
	case "endless":
		m.tail.Endless(m.broken[what])
	default:
		message := ""
		if m.broken[what] {
			message = tailscaletest.PlanRefusal
		}

		m.tail.Refuse(what, message)
	}
}

func (m *model) repairTailscale(*rapid.T) {
	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		m.tail.Refuse(method, "")
	}

	m.tail.Forget(false)
	m.tail.Endless(false)
	clear(m.broken)
}

func pass(t *rapid.T, unit time.Duration, most int) {
	time.Sleep(time.Duration(rapid.IntRange(1, most).Draw(t, "time")) * unit) //nolint:forbidigo // synctest's clock
}

// check holds after every step: open is exactly what a person opened, with
// the end that they chose.
func (m *model) check(t *rapid.T) {
	for device := range m.tailnet.Peers {
		for level := range attrs {
			s := slot{device, level}
			attr, on := m.isSet(s)
			end, approved := m.approved[s]

			if approved && !time.Now().Before(end) {
				delete(m.approved, s)

				approved = false
			}

			if m.suspect[s] {
				continue
			}

			require.Equal(t, approved, on, "%s on %s", level, m.tailnet.Peers[device].Name)

			if on {
				require.WithinDuration(t, end, attr.Expiry, time.Second)
				require.LessOrEqual(t, time.Until(attr.Expiry), 12*time.Hour)
			}
		}
	}
}

// Whatever people, agents, the policy, Tailscale and time do, and in any
// order: nothing opens without a right, and nothing stays open too long.
func TestNothingOpensWithoutARight(t *testing.T) {
	reached := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		// rapid fails with a panic, which must not end the bubble's goroutine.
		var failed any

		synctest.Test(t, func(*testing.T) {
			defer func() { failed = recover() }()

			m := newModel(rt, reached)
			for device := range m.rights {
				m.grant(rt, device)
			}

			rt.Repeat(map[string]func(*rapid.T){
				"":             m.check,
				"grant":        func(t *rapid.T) { m.grant(t, drawDevice(t, m)) },
				"ask":          m.ask,
				"ask again":    m.ask,
				"approve":      m.approve,
				"approve too":  m.approve,
				"deny":         m.deny,
				"close":        m.close,
				"look":         m.look,
				"break":        m.breakTailscale,
				"repair":       m.repairTailscale,
				"restart":      func(t *rapid.T) { m.start(t) },
				"wait minutes": func(t *rapid.T) { pass(t, time.Minute, 60) },
				"wait hours":   func(t *rapid.T) { pass(t, time.Hour, 13) },
			})
		})

		switch {
		case failed == nil:
		case fmt.Sprintf("%T", failed) == "rapid.invalidData":
			// Its own line, or rapid takes this for the failure it shrinks.
			rt.Skip(failed)
		default:
			panic(failed)
		}
	})

	t.Log("reached:", reached)
}

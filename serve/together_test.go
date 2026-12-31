package serve

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/api"
	"github.com/kradalby/tsjit/tailscaletest"
)

type delaysKey struct{}

// delays are how long each call to Tailscale and Discord takes, before it does
// something and after, for one operation.
type delays struct {
	mu   sync.Mutex
	left []time.Duration
}

func (d *delays) next() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()

	if len(d.left) == 0 {
		return 0
	}

	next := d.left[0]
	d.left = d.left[1:]

	return next
}

// slow is a Tailscale that takes the time that the caller's context says.
type slow struct{ *tailscaletest.API }

func (s slow) RoundTrip(r *http.Request) (*http.Response, error) {
	d, _ := r.Context().Value(delaysKey{}).(*delays)
	if d == nil {
		return s.API.RoundTrip(r)
	}

	time.Sleep(d.next()) //nolint:forbidigo // synctest's clock

	if err := r.Context().Err(); err != nil {
		return nil, err
	}

	resp, err := s.API.RoundTrip(r)
	time.Sleep(d.next()) //nolint:forbidigo // synctest's clock

	return resp, err
}

const (
	yes, no = "yes", "no"
	// What is on after a failed approval or close: nothing, or nobody knows.
	nothing, maybe = "left nothing open", "may be open"
	still, unclear = "This is still open", "cannot tell"
	unread         = "unread"
	timeIsUp       = "time is up"
)

// scene is one level of one device, which people answer for at the same time.
type scene struct {
	place

	level access.Level
	offer access.Offer
	// first is the newest request before anything happens.
	first *asked
	// until is its end, and was what is on, before anything happens.
	until time.Time
	was   tailscaletest.Attribute
	known map[access.RequestID]bool
}

// world is what a scene comes to when everything happens one at a time.
type world struct { //nolint:recvcheck // what comes after is a copy
	state access.State
	by    tailcfg.UserID
	on    bool
	// denies means that the denial still counts.
	denies bool
	// again is the state of the newest request after the first.
	again   access.State
	offered bool
	may     [12]bool
	// api means that the device may talk to tsjit also without the offer.
	api bool
	// tried means that tsjit knows what it is for, also without an offer.
	tried bool
	// runs means that the first request, or its denial, still runs out.
	runs bool
	// busy is the answer or close that Tailscale has now. Others wait for it.
	busy string
	// late means that the time ran out during that answer.
	late bool
}

type operation struct {
	kind   string
	person int
	user   tailcfg.UserID
	start  time.Time
	end    time.Time
	// until is when a wait gives up.
	until time.Time
	got   string
	// id is the request that an ask got.
	id access.RequestID
}

// String keeps the report of a failure short.
func (o operation) String() string {
	const clock = "15:04:05.0000"

	return fmt.Sprintf("\n%s to %s: %s by %d got %q %s", o.start.Format(clock), o.end.Format(clock), o.kind, o.person, o.got, o.id)
}

// after returns the worlds that an operation can leave, given what it got: none
// if it cannot have got that here.
func (w world) after(o operation) []world { //nolint:gocyclo,cyclop,funlen,gocognit // one case per rule
	may := w.may[o.person]

	switch o.kind {
	case "take right", "give right":
		w.may[o.person] = o.kind == "give right"
	case "take offer", "give offer":
		w.offered = o.kind == "give offer"
	case timeIsUp:
		switch {
		case w.runs && w.busy == "approve":
			w.late = true
		case w.runs:
			w.over()
		}

		w.runs = false
	case "approve", "approve new":
		can := may && w.offered && w.again == access.StateWaiting
		if o.kind == "approve" {
			can = may && w.offered && (w.state == access.StateWaiting || w.denies && w.by == o.user)
		}

		if can == (o.got == no) || o.got != no && w.busy != "" {
			return nil
		}

		if o.got != no {
			w.busy, w.tried = o.kind, true
		}
	case "approve done", "approve new done":
		if w.late {
			w.over()
		}

		w.busy, w.late = "", false

		switch o.got {
		case yes:
			w.on = true
			w.ended()

			if o.kind == "approve done" {
				w.state, w.by, w.runs, w.denies = access.StateOpen, o.user, false, false
			} else {
				w.again = access.StateOpen
			}
		case nothing:
			w.on = false
			w.ended()
		case maybe:
			return w.eitherWay()
		}
	case "deny":
		can := may && w.state == access.StateWaiting
		if can == (o.got == no) || o.got != no && w.busy != "" {
			return nil
		}

		if can {
			w.state, w.by, w.runs, w.denies = access.StateDenied, o.user, false, true
		}
	case "close":
		// What the page still knew may be gone when the close has its turn.
		can := may && (w.offered || w.tried)
		if o.got == no && can || o.got != no && (!may || !can && w.on || w.busy != "") {
			return nil
		}

		if o.got != no {
			w.busy = o.kind
		}
	case "close done":
		w.busy = ""

		switch o.got {
		case yes:
			w.on, w.tried = false, false
			w.ended()
		case still:
			if !w.on {
				return nil
			}
		case unclear:
			if w.on {
				return w.eitherWay()
			}
		}
	case "look", "wait":
		want := string(w.state)
		// The right counts when a wait begins.
		if !w.api && !w.offered && (o.kind == "look" || o.got == no) {
			want = no
		}

		if o.got != want || o.kind == "wait" && w.state == access.StateWaiting && o.got != no && o.end.Before(o.until) {
			return nil
		}
	case "ask":
		return w.asked(o)
	case "ask done":
		if o.got != string(w.again) {
			return nil
		}
	case "ask over":
		if o.got != string(access.StateEnded) {
			return nil
		}
	}

	return []world{w}
}

// over is what becomes of the first request when its time is up.
func (w *world) over() {
	if w.denies = false; w.state == access.StateWaiting {
		w.state = access.StateExpired
	}
}

// ended is what becomes of a request when its access is over.
func (w *world) ended() {
	for _, state := range []*access.State{&w.state, &w.again} {
		if *state == access.StateOpen {
			*state = access.StateEnded
		}
	}
}

// eitherWay is what a call that got lost leaves.
func (w world) eitherWay() []world {
	other := w
	other.on = !w.on

	return []world{w, other}
}

func (w world) asked(o operation) []world {
	var want string

	switch {
	case !w.offered:
		want = no
	case w.denies:
		want = string(w.state)
	case w.state == access.StateWaiting, w.again == access.StateWaiting:
		want = string(access.StateWaiting)
	case o.got == unread:
		want = unread
	case w.on:
		want = string(access.StateOpen)
	default:
		w.ended()
		w.again = access.StateWaiting

		return []world{w}
	}

	if want != o.got {
		return nil
	}

	return []world{w}
}

// explains reports whether the operations, one after another in some order that
// keeps to their times, got their answers and left a world.
func (w world) explains(todo []operation, end world) bool {
	if len(todo) == 0 {
		w.runs = end.runs

		return w == end
	}

	for i, o := range todo {
		if slices.ContainsFunc(todo, func(other operation) bool { return other.end.Before(o.start) }) {
			continue
		}

		for _, next := range w.after(o) {
			left := slices.Delete(slices.Clone(todo), i, i+1)

			switch {
			case o.kind == "ask" && next.again != w.again && next.again == access.StateWaiting:
				// It answers when people have heard of it, with how it stands
				// then. An earlier one that ended stays so.
				for j := range left {
					if left[j].kind == "ask done" {
						left[j].kind = "ask over"
					}
				}

				o.kind, o.start = "ask done", o.end
				left = append(left, o)
			case next.busy != "" && w.busy == "":
				done := o
				done.kind += " done"
				left = append(left, done)
			}

			if next.explains(left, end) {
				return true
			}
		}
	}

	return false
}

// do has a person, an agent or the policy do something, and notes what came of
// it.
func (m *model) do(ctx context.Context, s scene, o *operation) { //nolint:gocyclo,cyclop,funlen // one case per kind
	call := func(h http.Handler, method, path, contentType, body string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, m.request(ctx, o.person, method, path, contentType, body))

		return w.Code, w.Body.String()
	}
	tap := func(path string, v url.Values) {
		status, body := call(m.h.Page, http.MethodPost, path, "application/x-www-form-urlencoded", v.Encode())
		o.got = no

		switch status {
		case http.StatusSeeOther:
			o.got = yes
		case http.StatusBadGateway:
			for _, how := range []string{nothing, maybe, still, unclear} {
				if strings.Contains(body, how) {
					o.got = how
				}
			}
		}
	}
	ask := func(method, path, body string) {
		// Tailscale may never answer.
		limited, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()

		o.person, ctx = s.device, limited

		var got api.Request

		status, body := call(m.h.API, method, path, "application/json", body)

		switch _ = json.Unmarshal([]byte(body), &got); status {
		case http.StatusOK:
			o.got, o.id = string(got.State), got.ID
		case http.StatusConflict:
			o.got = string(access.StateDenied)
		case http.StatusBadGateway:
			o.got = unread
		default:
			o.got = no
		}
	}
	policy := func(device int, change func(*rights)) {
		m.policy.Lock()
		defer m.policy.Unlock()

		r := rights{request: maps.Clone(m.rights[device].request), approve: slices.Clone(m.rights[device].approve)}
		change(&r)
		m.give(device, r)

		o.got = yes
	}
	approval := url.Values{"for": {s.length().String()}, "offer": {s.offer.Digest()}}
	path := "/r/" + string(s.first.id)

	o.start = time.Now()

	switch o.kind {
	case "take right":
		policy(o.person, func(r *rights) {
			r.approve = slices.DeleteFunc(r.approve, func(l access.Level) bool { return l == s.level })
		})
	case "give right":
		policy(o.person, func(r *rights) {
			if !slices.Contains(r.approve, s.level) {
				r.approve = append(r.approve, s.level)
			}
		})
	case "take offer":
		policy(s.device, func(r *rights) { delete(r.request, s.level) })
	case "give offer":
		policy(s.device, func(r *rights) {
			if r.request == nil {
				r.request = map[access.Level]access.Offer{}
			}

			r.request[s.level] = s.offer
		})
	case "approve":
		tap(path, approval)
	case "approve new":
		o.got = no

		_, page := m.get(o.person, "/") //nolint:contextcheck // the phone stays until its tap
		for _, link := range cardRE.FindAllStringSubmatch(page, -1) {
			if !s.known[access.RequestID(link[1])] {
				tap("/r/"+link[1], approval)
			}
		}
	case "deny":
		tap(path, url.Values{"answer": {"deny"}})
	case "close":
		tap("/close", m.closeForm(s.place))
	case "look":
		ask(http.MethodGet, "/v1/requests/"+string(s.first.id), "")
	case "wait":
		o.until = o.start.Add(time.Minute)
		ask(http.MethodGet, "/v1/requests/"+string(s.first.id)+"?wait=1m", "")
		if o.got != no {
			// It hears at once.
			o.start = time.Now()
		}
	case "ask":
		ask(http.MethodPost, "/v1/requests", `{"level":"`+string(s.level)+`","reason":"`+secret+`"}`)
	}

	o.end = time.Now()
}

func isTap(kind string) bool {
	return slices.Contains([]string{"approve", "approve new", "deny", "close"}, kind)
}

func (s scene) length() time.Duration { return min(30*time.Minute, time.Duration(s.offer.Max)) }

func drawMoment(t *rapid.T, what string) time.Duration {
	return time.Duration(rapid.IntRange(0, 6).Draw(t, what)) * time.Second
}

// drawScene picks a level that a device asked for and can ask for now. It is
// about to run out, sometimes.
func drawScene(t *rapid.T, m *model) scene {
	a := drawAsked(t, m)
	for _, later := range m.asked {
		if later.device == a.device && later.level == a.level {
			a = later
		}
	}

	offer, offered := m.rights[a.device].request[a.level]
	s := scene{place: place{a.device, offer.Attr}, level: a.level, offer: offer, first: a, until: a.until, known: map[access.RequestID]bool{}}
	runs := a.now() == access.StateWaiting || a.denied()

	if opener := m.opener(s.place); !offered || m.tailnet.Peers[a.device].Err != nil || opener != nil && opener != a || a.now() == access.StateOpen && opener != a ||
		runs && a.addr != m.tailnet.Peers[a.device].Addr {
		t.Skip("there is more to it than one request")
	}

	if time.Since(a.until) > 23*time.Hour {
		t.Skip("tsjit may forget it meanwhile")
	}

	if tried, ok := m.tried[s.place]; ok && tried.level != s.level {
		t.Skip("it was for another level")
	}

	if m.waiting(a.device) > 8 {
		t.Skip("too many wait")
	}

	if left := time.Until(a.until) - 6*time.Second; runs && left > 0 && rapid.IntRange(0, 7).Draw(t, "about to run out") == 0 {
		// Hours of looking for changes cost real time.
		m.leave()
		time.Sleep(left) //nolint:forbidigo // synctest's clock
		m.check(t)
	}

	// Longer than anything here takes.
	soon := time.Now().Add(15 * time.Minute)
	s.was, _ = m.isOn(s.place)

	ends := []time.Time{m.tried[s.place].until, s.was.Expiry}
	if a.now() == access.StateOpen {
		// tsjit may still know an earlier end than somebody has set since.
		ends = append(ends, a.until)
	}

	for _, end := range ends {
		if time.Now().Before(end) && end.Before(soon) {
			t.Skip("it ends meanwhile")
		}
	}

	for _, a := range m.asked {
		s.known[a.id] = true
	}

	return s
}

// world is how a scene stands in the model.
func (m *model) world(s scene) world {
	level, _ := m.levelOfTried(s.place)
	w := world{state: s.first.now(), by: s.first.by, tried: level == s.level, denies: s.first.denied()}
	w.runs = w.state == access.StateWaiting || w.denies
	_, w.on = m.isOn(s.place)
	_, w.offered = m.rights[s.device].request[s.level]

	for l := range m.rights[s.device].request {
		w.api = w.api || l != s.level
	}

	w.api = w.api || len(m.rights[s.device].approve) > 0

	for person := range m.rights {
		w.may[person] = m.mayAnswer(person, s.level)
	}

	return w
}

// together has people, agents and the policy do things at the same time. It
// comes out as if they did them one after another.
func (m *model) together(t *rapid.T) { //nolint:funlen // drawn, run and judged
	s := drawScene(t, m)

	var people []int

	for person, p := range m.tailnet.Peers {
		if m.isPerson(person) && person != s.device && p.Addr != "" && p.Err == nil {
			people = append(people, person)
		}
	}

	if len(people) == 0 {
		t.Skip("nobody can be looked up")
	}

	before := m.world(s)
	idle := !before.runs && !before.on
	notified := m.notified.Load()

	kinds := []string{"approve", "approve", "deny", "close", "close", "look", "wait", "take right", "take right"}
	if rapid.Bool().Draw(t, "offers change") {
		// The right to ask counts again at the tap, so an ask that is already
		// under way may outlive it.
		kinds = append(kinds, "take offer", "give offer")
	} else {
		kinds = append(kinds, "ask", "ask", "approve new", "give right")
	}

	operations := make([]operation, rapid.IntRange(2, 5).Draw(t, "operations"))
	// Drawn before anything runs: rapid ends a history in a draw.
	runs := make([]func(), len(operations))
	able := slices.DeleteFunc(slices.Clone(people), func(person int) bool { return !before.may[person] })
	// Chance rarely approves what one ask made while another ask still reads.
	script := idle && len(able) > 0 && len(operations) > 2 && slices.Contains(kinds, "ask") && rapid.Bool().Draw(t, "script")

	for i := range operations {
		o := &operations[i]
		o.kind = rapid.SampledFrom(kinds).Draw(t, "kind")
		o.person = rapid.SampledFrom(people).Draw(t, "person")
		begin := drawMoment(t, "start")
		d := &delays{}

		for range 5 {
			d.left = append(d.left, drawMoment(t, "takes")+time.Duration(i+1)*100)
		}

		if script && i < 3 {
			o.kind = []string{"ask", "ask", "approve new"}[i]
			o.person = able[0]
			begin = time.Duration(i) * time.Second
			d.left = [][]time.Duration{{0, 5 * time.Second}, {0, 0, d.left[0]}, nil}[i]
		}

		o.user = m.tailnet.Peers[o.person].UserID
		// A tap is done, also if the phone leaves after the page has read it.
		leaves := isTap(o.kind) && !m.cannot(http.MethodGet) && rapid.Bool().Draw(t, "phone leaves")
		stays := drawMoment(t, "stays") + 1

		runs[i] = func() {
			// A little apart, so that a replay has the same order.
			time.Sleep(begin + time.Duration(i+1)) //nolint:forbidigo // synctest's clock

			ctx, cancel := context.WithCancel(context.WithValue(m.ctx, delaysKey{}, d))
			defer cancel()

			if leaves {
				time.AfterFunc(stays, cancel)
			}

			m.do(ctx, s, o)
		}
	}

	var all sync.WaitGroup
	for _, run := range runs {
		all.Go(run)
	}

	all.Wait()
	synctest.Wait()

	history := append(slices.Clone(operations), m.heard(s.first)...)
	if before.runs && !s.first.until.After(time.Now()) {
		history = append(history, operation{kind: timeIsUp, start: s.first.until, end: s.first.until})
	}

	m.absorb(t, s, operations)
	end := m.world(s)

	for _, a := range m.asked {
		if !s.known[a.id] {
			end.again = a.now()
			notified++
		}
	}

	require.Equal(t, notified, m.notified.Load(), "people hear of each request once")
	require.True(t, before.explains(history, end), "no order explains it: from %+v%v\nto %+v", before, history, end)

	for i, o := range operations {
		m.reached["at once: "+o.kind+" "+o.got]++

		if slices.ContainsFunc(operations[i+1:], func(b operation) bool { return o.start.Before(b.end) && b.start.Before(o.end) }) {
			m.reached["overlap"]++
		}
	}
}

// heard takes out the calls that waited for a request and are over.
func (m *model) heard(a *asked) []operation {
	var heard []operation

	m.waiters = slices.DeleteFunc(m.waiters, func(w *waiter) bool {
		if w.asked != a {
			return false
		}

		select {
		case <-w.done:
		default:
			return false
		}

		var got api.Request

		_ = json.Unmarshal([]byte(w.body), &got)
		o := operation{kind: "wait", start: w.at, end: w.at, until: w.until, got: cmp.Or(string(got.State), no)}

		// All that wait together hear the same.
		if !slices.Contains(heard, o) {
			heard = append(heard, o)
		}

		return true
	})

	return heard
}

// absorb takes in what the operations left. That it can be so is for the world
// to say, but the end of what is open is checked here.
func (m *model) absorb(t *rapid.T, s scene, operations []operation) {
	var (
		fresh    []*asked
		answered time.Time
	)

	for _, o := range operations {
		if isTap(o.kind) && o.kind != "close" && o.got != no && o.end.After(answered) {
			answered = o.end
		}

		isKnown := slices.ContainsFunc(fresh, func(a *asked) bool { return a.id == o.id })
		if o.id != "" && !s.known[o.id] && !isKnown {
			fresh = append(fresh, &asked{
				device: s.device, level: s.level, id: o.id, reason: secret, addr: m.tailnet.Peers[s.device].Addr,
			})
		}
	}

	for _, a := range append(fresh, s.first) {
		r, err := m.store.Get(a.id)
		require.NoError(t, err)

		a.by, a.offer = r.AnsweredBy.ID, r.Offer
		if r.State != access.StateExpired || a.state == "" {
			a.state, a.until = r.State, r.Until
		}

		if !answered.IsZero() {
			a.answered = answered
		}

		require.False(t, a.denied() && a.until.After(time.Now().Add(time.Hour)), "denied for too long")
	}

	require.LessOrEqual(t, len(slices.DeleteFunc(append(slices.Clone(fresh), s.first), func(a *asked) bool {
		return a.now() != access.StateWaiting
	})), 1, "one request at a time")

	// The newest is the one that is not over, if there is one.
	if i := slices.IndexFunc(fresh, func(a *asked) bool { return a.now() != access.StateEnded }); i >= 0 {
		newest := fresh[i]
		fresh = append(slices.Delete(fresh, i, i+1), newest)
	}

	m.asked = append(m.asked, fresh...)
	delete(m.tried, s.place)

	for _, a := range m.store.Tried() {
		if a.Device.ID == m.tailnet.Peers[s.device].ID && a.Offer.Attr == s.attr {
			m.tried[s.place] = tried{a.Level, a.Until}
		}
	}

	m.isAsChosen(t, s, operations)

	// What was refused may change nothing, so open pages may stay as they are.
	if len(fresh) > 0 || slices.ContainsFunc(operations, func(o operation) bool { return isTap(o.kind) && o.got != no }) {
		m.told()
	}
}

// isAsChosen checks that what is on ends when a person said.
func (m *model) isAsChosen(t *rapid.T, s scene, operations []operation) {
	unsure := slices.ContainsFunc(operations, func(o operation) bool { return o.got == maybe || o.got == unclear })
	attr, on := m.isOn(s.place)

	switch {
	case !on:
		delete(m.approved, s.place)
		delete(m.suspect, s.place)
	case attr != s.was:
		require.True(t, slices.ContainsFunc(operations, func(o operation) bool {
			if !strings.HasPrefix(o.kind, "approve") || o.got == no {
				return false
			}

			return m.broken["endless"] && attr.Expiry.IsZero() ||
				attr.Expiry.After(o.start.Add(s.length()-2*time.Second)) && !attr.Expiry.After(o.end.Add(s.length()))
		}), "nobody chose the end %s", attr.Expiry)

		m.approved[s.place] = attr.Expiry
		delete(m.suspect, s.place)
	}

	if on && unsure {
		delete(m.approved, s.place)
		m.suspect[s.place] = true
	}

	// An end that somebody changed elsewhere shows at the next ask.
	if s.first.now() == access.StateOpen && on && !unsure && !s.first.until.Equal(s.until) {
		require.True(t, s.first.until.Equal(attr.Expiry), "open until %s, not %s", attr.Expiry, s.first.until)
	}
}

// The same from one small world, where every history is about that.
func TestTogether(t *testing.T) {
	reached := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		rapid.SyncTest(rt, func(rt *rapid.T) {
			m := newModel(rt, reached)
			defer func() { m.stop() }()

			m.give(0, rights{request: map[access.Level]access.Offer{
				levels[0]: {Attr: attrs[0], Opens: "Things", Max: access.Duration(2 * time.Hour)},
			}})

			for _, person := range []int{2, 3, 4} {
				m.give(person, rights{approve: levels[:1]})
			}

			m.askAs(rt, 0, levels[0])

			for range 3 {
				if len(m.asked) > 0 {
					m.together(rt)
					m.check(rt)
				}
			}
		})
	})

	t.Log("reached:", reached)
}

package page

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"html"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/policy"
	"github.com/kradalby/tsjit/tailscaletest"
)

const (
	host = "tsjit." + tailscaletest.Domain

	phone   = "100.64.0.2:4711"
	tablet  = "100.64.0.3:4711"
	tagged  = "100.64.0.4:4711"
	nobody  = "100.64.0.5:4711"
	juniors = "100.64.0.6:4711"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

type quiet struct{}

func (quiet) Notify(context.Context, access.Request) error { return nil }

type fixture struct {
	http.Handler

	store   *access.Store
	tailnet *tailscaletest.Tailnet
	api     *tailscaletest.API
	// reads counts what tsjit asked Tailscale about devices.
	reads atomic.Int64
	// meanwhile, if set, happens once while an answer of Tailscale is on its way.
	meanwhile func()
	log       bytes.Buffer
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newFixture(t testing.TB) *fixture {
	t.Helper()

	grant := func(v string) tailcfg.PeerCapMap {
		return tailcfg.PeerCapMap{policy.Cap: {tailcfg.RawMessage(v)}}
	}
	all := grant(`{"approve":["deploy","elevated"]}`)
	f := &fixture{
		api: &tailscaletest.API{},
		tailnet: &tailscaletest.Tailnet{Peers: []tailscaletest.Peer{
			{Addr: "100.64.0.1", ID: "nBox", Name: "box", Tags: []string{"tag:dev"}, Caps: grant(`{"request":{
				"deploy":  {"attr":"custom:jitDeploy","opens":"Root on web & db","max":"2h"},
				"elevated":{"attr":"custom:jitElevated","opens":"Orders","max":"8h"}}}`)},
			{Addr: "100.64.0.2", ID: "nPhone", Name: "phone", UserID: 1, User: "Ada", Caps: all},
			{Addr: "100.64.0.3", ID: "nTablet", Name: "tablet", UserID: 2, User: "Grace", Caps: all},
			{Addr: "100.64.0.4", ID: "nServer", Name: "server", Tags: []string{"tag:server"}, Caps: all},
			{Addr: "100.64.0.5", ID: "nNobody", Name: "nobody", UserID: 3, User: "Eve"},
			{Addr: "100.64.0.6", ID: "nJunior", Name: "junior", UserID: 4, User: "Kim", Caps: grant(`{"approve":["elevated"]}`)},
		}},
	}
	log := slog.New(slog.NewTextHandler(&f.log, nil))

	reader, err := policy.NewReader(f.tailnet, log)
	require.NoError(t, err)

	ts, err := access.NewTailscale(access.TailscaleConfig{HTTP: &http.Client{
		Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet {
				f.reads.Add(1)
			}

			resp, err := f.api.RoundTrip(r)
			if meanwhile := f.meanwhile; meanwhile != nil {
				f.meanwhile = nil
				meanwhile()
			}

			return resp, err
		}),
	}})
	require.NoError(t, err)

	f.store, err = access.New(access.Config{
		Attributes: ts, Rights: reader, Notifier: quiet{}, Registerer: prometheus.NewRegistry(), Log: log,
	})
	require.NoError(t, err)

	f.Handler, err = New(Config{Store: f.store, Policy: reader, Log: log})
	require.NoError(t, err)

	return f
}

func (f *fixture) ask(t testing.TB, reason access.Reason) string {
	t.Helper()

	box, err := f.store.Ask(t.Context(), access.Device{ID: "nBox", Name: "box", Addr: addr("100.64.0.1")}, "deploy", reason)
	require.NoError(t, err)

	return "/r/" + string(box.ID)
}

func (f *fixture) isSet() bool {
	_, ok := f.api.Attribute("nBox", "custom:jitDeploy")

	return ok
}

func (f *fixture) get(t testing.TB, from, path string) *httptest.ResponseRecorder {
	t.Helper()

	// A stream that must not start would go on.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	return f.do(t, httptest.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil), from)
}

func (f *fixture) post(t testing.TB, from, path string, form url.Values, headers ...string) *httptest.ResponseRecorder {
	t.Helper()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")

	return f.do(t, r, from, headers...)
}

var hiddenRE = regexp.MustCompile(`<input[^>]*type="hidden"[^>]*>`)

// tap posts one button of the page that body is, with its hidden fields.
func (f *fixture) tap(t testing.TB, from, path, body string, button url.Values) *httptest.ResponseRecorder {
	t.Helper()

	form := maps.Clone(button)

	for _, input := range hiddenRE.FindAllString(body, -1) {
		name := regexp.MustCompile(`name="([^"]*)"`).FindStringSubmatch(input)
		value := regexp.MustCompile(`value="([^"]*)"`).FindStringSubmatch(input)
		form.Set(html.UnescapeString(name[1]), html.UnescapeString(value[1]))
	}

	return f.post(t, from, path, form)
}

func (f *fixture) do(t testing.TB, r *http.Request, from string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()

	r.RemoteAddr = from
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}

	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)

	return w
}

var (
	halfHour = url.Values{"for": {"30m"}, "offer": {access.Offer{Attr: "custom:jitDeploy", Opens: "Root on web & db", Max: access.Duration(2 * time.Hour)}.Digest()}}
	deny     = url.Values{"answer": {"deny"}}

	closeDeploy = url.Values{"device": {"nBox"}, "attr": {"custom:jitDeploy"}}
)

func TestRequestPage(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, `<script>alert("hi")</script> & more`)

	w := f.get(t, phone, path)
	require.Equal(t, http.StatusOK, w.Code)

	body := w.Body.String()
	require.True(t, strings.HasPrefix(body, "<!DOCTYPE html>"))
	require.Contains(t, body, "Signed in as Ada")
	require.Contains(t, body, "box")
	require.Contains(t, body, "deploy")
	require.Contains(t, body, "Root on web &amp; db")
	require.Contains(t, body, "30 min")
	require.Contains(t, body, "2 hours")
	require.NotContains(t, body, "8 hours")
	require.Contains(t, body, "not checked")

	// The reason is text, never markup.
	require.NotContains(t, body, "<script>alert")
	require.Contains(t, body, "&lt;script&gt;alert")

	// Opening the link changes nothing.
	require.Len(t, f.store.Waiting(), 1)
	require.False(t, f.isSet())
}

func TestPageHeaders(t *testing.T) {
	f := newFixture(t)

	// Refusals carry them too.
	for _, from := range []string{phone, nobody} {
		h := f.get(t, from, "/").Header()
		require.Contains(t, h.Get("Content-Security-Policy"), "frame-ancestors 'none'")
		require.Contains(t, h.Get("Content-Security-Policy"), "default-src 'none'")
		require.Equal(t, "DENY", h.Get("X-Frame-Options"))
		require.Equal(t, "no-store", h.Get("Cache-Control"))
		require.Equal(t, "nosniff", h.Get("X-Content-Type-Options"))
	}
}

// The stream script must run after htmx has loaded and before htmx starts, or
// the page is never live. htmxjs starts after every deferred script, but an
// async one can still come late.
func TestStreamScriptRunsBeforeHTMXStarts(t *testing.T) {
	scripts := regexp.MustCompile(`<script[^>]*>`).FindAllString(newFixture(t).get(t, phone, "/").Body.String(), -1)

	require.Len(t, scripts, 2)
	require.Contains(t, scripts[0], "htmx.min.js")
	require.Contains(t, scripts[1], "hx-sse.min.js")

	for _, script := range scripts {
		require.NotContains(t, script, "async")
	}
}

func TestStaticFiles(t *testing.T) {
	f := newFixture(t)
	body := f.get(t, phone, "/").Body.String()

	found := 0

	for part := range strings.SplitSeq(body, `"`) {
		if !strings.HasPrefix(part, "/static/") && !strings.HasPrefix(part, "/_kra/") {
			continue
		}

		found++

		w := f.get(t, phone, part)
		require.Equal(t, http.StatusOK, w.Code, part)
		require.Contains(t, w.Header().Get("Cache-Control"), "immutable", part)
	}

	require.Equal(t, 3, found, "a stylesheet and two scripts")
}

func TestApprove(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")

	w := f.post(t, phone, path, halfHour)
	require.Equal(t, http.StatusSeeOther, w.Code, w.Body.String())
	require.Equal(t, path, w.Header().Get("Location"))
	require.True(t, f.isSet())

	body := f.get(t, phone, path).Body.String()
	require.Contains(t, body, "Open until")
	require.Contains(t, body, "Ada")
	require.NotContains(t, body, "30 min</button>")
}

// The same words for another attribute are another offer.
func TestApproveAfterTheAttributeChanged(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	old := f.get(t, phone, path).Body.String()

	f.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[0].Caps = tailcfg.PeerCapMap{policy.Cap: {
			`{"request":{"deploy":{"attr":"custom:jitNew","opens":"Root on web & db","max":"2h"}}}`,
		}}
	})

	w := f.tap(t, phone, path, old, url.Values{"for": {"30m"}})
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.False(t, f.isSet())

	_, isOn := f.api.Attribute("nBox", "custom:jitNew")
	require.False(t, isOn)
}

// The approver opens what the page said, or nothing.
func TestApproveAfterTheOfferChanged(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	old := f.get(t, phone, path).Body.String()
	require.Contains(t, old, "Root on web &amp; db")

	f.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[0].Caps = tailcfg.PeerCapMap{policy.Cap: {
			`{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"Root on everything","max":"2h"}}}`,
		}}
	})

	w := f.tap(t, phone, path, old, halfHour)
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.False(t, f.isSet())
	require.Contains(t, w.Body.String(), "Root on everything")

	// Another page that is still old does not count either.
	require.Equal(t, http.StatusConflict, f.tap(t, tablet, path, old, halfHour).Code)
	require.False(t, f.isSet())

	require.Equal(t, http.StatusSeeOther, f.tap(t, phone, path, w.Body.String(), halfHour).Code)
	require.True(t, f.isSet())
}

// A page with buttons that no longer work must get new ones.
func TestApproveAfterTheLimitWentDown(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	old := f.get(t, phone, path).Body.String()

	f.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[0].Caps = tailcfg.PeerCapMap{policy.Cap: {
			`{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"Root on web & db","max":"20m"}}}`,
		}}
	})

	w := f.tap(t, phone, path, old, url.Values{"for": {"2h"}})
	require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
	require.False(t, f.isSet())
	require.NotContains(t, w.Body.String(), "2 hours</button>")
	require.Contains(t, w.Body.String(), "20 min</button>")
}

func TestDeny(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")

	require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, deny).Code)
	require.False(t, f.isSet())

	// Who denied can change their mind; others cannot.
	require.Contains(t, f.get(t, phone, path).Body.String(), "30 min</button>")

	body := f.get(t, tablet, path).Body.String()
	require.Contains(t, body, "Denied by Ada")
	require.NotContains(t, body, "30 min</button>")

	w := f.post(t, tablet, path, halfHour)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "Nothing changed")
	require.False(t, f.isSet())

	require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)
	require.True(t, f.isSet())
}

// A device that may ask and answer has a person, but not for its own requests.
func TestOwnRequest(t *testing.T) {
	f := newFixture(t)
	f.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[1].Caps = tailcfg.PeerCapMap{policy.Cap: append(n.Peers[0].Caps[policy.Cap], n.Peers[1].Caps[policy.Cap]...)}
	})

	r, err := f.store.Ask(t.Context(), access.Device{ID: "nPhone", Name: "phone", Addr: addr("100.64.0.2")}, "deploy", "Mine")
	require.NoError(t, err)

	path := "/r/" + string(r.ID)

	body := f.get(t, phone, path).Body.String()
	require.NotContains(t, body, "<button")
	require.Contains(t, body, "on another device")

	body = f.get(t, tablet, path).Body.String()
	require.Contains(t, body, "<button")
	require.NotContains(t, body, "on another device")

	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, halfHour).Code)
	require.NotContains(t, f.get(t, phone, path).Body.String(), "on another device")
}

func TestOldPage(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")

	require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)

	w := f.post(t, tablet, path, deny)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "Nothing changed")
	require.True(t, f.isSet())
}

// What Tailscale answers while the plan lacks the feature.
func TestApproveOnAPlanWithoutAttributes(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	f.api.Refuse(http.MethodPost, tailscaletest.PlanRefusal)
	f.api.Refuse(http.MethodDelete, tailscaletest.PlanRefusal)

	w := f.post(t, phone, path, halfHour)
	require.Equal(t, http.StatusBadGateway, w.Code)

	body := w.Body.String()
	require.Contains(t, body, "left nothing open")
	require.Contains(t, body, tailscaletest.PlanRefusal)
	// For another try.
	require.Contains(t, body, "30 min</button>")
}

func TestApproveThatCannotBeUndone(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	f.api.Endless(true)
	f.api.Refuse(http.MethodGet, "down")
	f.api.Refuse(http.MethodDelete, "down")

	w := f.post(t, phone, path, halfHour)
	require.Equal(t, http.StatusBadGateway, w.Code)
	require.Contains(t, w.Body.String(), "may be open")
	require.NotContains(t, w.Body.String(), "left nothing open")

	// It has no end and no offer, but a way to close it.
	f.api.Refuse(http.MethodGet, "")
	f.api.Refuse(http.MethodDelete, "")
	f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[0].Caps = nil })
	require.NotContains(t, f.get(t, phone, path).Body.String(), "Approved by")

	list := f.get(t, tablet, "/").Body.String()
	require.Contains(t, list, "without an end")
	require.NotContains(t, f.get(t, juniors, "/").Body.String(), "Close now")
	require.Equal(t, http.StatusSeeOther, f.tap(t, tablet, "/close", list, url.Values{}).Code)
	require.False(t, f.isSet())
}

// Tailscale may do what nobody heard of, also after the undo.
func TestApproveThatArrivesLate(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	f.api.Refuse(http.MethodPost, "down")
	require.Contains(t, f.post(t, phone, path, halfHour).Body.String(), "left nothing open")

	f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[0].Caps = nil })
	require.NotContains(t, f.get(t, phone, "/").Body.String(), "Close now")

	f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})
	require.Contains(t, f.get(t, phone, "/").Body.String(), "Close now")
}

func TestWhoMayNot(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")

	for name, from := range map[string]string{
		"no grant":      nobody,
		"tagged device": tagged,
		"other level":   juniors,
		"the asker":     "100.64.0.1:1",
		"unknown":       "100.64.0.99:1",
	} {
		t.Run(name, func(t *testing.T) {
			w := f.get(t, from, path)
			require.Equal(t, http.StatusForbidden, w.Code)
			require.NotContains(t, w.Body.String(), "Deploy the page")
			require.Equal(t, http.StatusForbidden, f.post(t, from, path, halfHour).Code)
			require.Equal(t, http.StatusForbidden, f.post(t, from, path, deny).Code)

			want := http.StatusForbidden
			if from == juniors {
				// Who may close something hears only that this is not theirs.
				want = http.StatusNotFound
			}

			require.Equal(t, want, f.post(t, from, "/close", closeDeploy).Code)
		})
	}

	require.False(t, f.isSet())
	require.Len(t, f.store.Waiting(), 1)

	// The right went away between opening the page and the tap.
	f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[1].Caps = nil })
	require.Equal(t, http.StatusForbidden, f.post(t, phone, path, halfHour).Code)

	// So did the device's right to ask.
	f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[0].Caps = nil })

	w := f.post(t, tablet, path, halfHour)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "no longer")
	require.False(t, f.isSet())
}

// slowBody lets something happen after the headers came and before the form.
type slowBody struct {
	io.Reader

	meanwhile func()
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.meanwhile != nil {
		b.meanwhile()
		b.meanwhile = nil
	}

	return b.Reader.Read(p)
}

// A tap that takes its time does not keep a right that is gone.
func TestRightLostDuringTheTap(t *testing.T) {
	for name, answer := range map[string]url.Values{"approve": halfHour, "deny": deny} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			path := f.ask(t, "Deploy the page")

			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+path, &slowBody{
				Reader: strings.NewReader(answer.Encode()),
				meanwhile: func() {
					f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[1].Caps = nil })
				},
			})
			w := f.do(t, r, phone, "Content-Type", "application/x-www-form-urlencoded", "Sec-Fetch-Site", "same-origin")

			require.Equal(t, http.StatusConflict, w.Code, w.Body.String())
			require.False(t, f.isSet())
			require.Len(t, f.store.Waiting(), 1)
		})
	}
}

// The owner reads the log to see who tried what.
func TestLogOfTapsThatFail(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	oldOffer := url.Values{"for": {"30m"}, "offer": {"old"}}

	for _, tt := range []struct {
		name, from, path string
		form             url.Values
		want             []string
	}{
		{"no right", juniors, path, halfHour, []string{"device=box", "level=deploy", "person=Kim"}},
		{"other offer", phone, path, oldOffer, []string{"device=box", "level=deploy", "person=Ada", "changed"}},
		{"no button", phone, path, url.Values{}, []string{"device=box", "level=deploy", "person=Ada"}},
		{"approved", phone, path, halfHour, nil},
		{"too late", tablet, path, deny, []string{"device=box", "level=deploy", "person=Grace", "answered"}},
		{"gone", tablet, "/r/aaaaaaaaaaaaaaaa", deny, []string{"path=/r/aaaaaaaaaaaaaaaa", "person=Grace", "unknown"}},
		{"close without a right", juniors, "/close", closeDeploy, []string{"path=/close", "person=Kim", "nBox", "custom:jitDeploy"}},
		{"closed", tablet, "/close", closeDeploy, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f.log.Reset()
			f.post(t, tt.from, tt.path, tt.form)

			log := f.log.String()
			require.Equal(t, len(tt.want) > 0, strings.Contains(log, "level=WARN"), log)
			require.LessOrEqual(t, strings.Count(log, "\n"), 1, log)
			require.NotContains(t, log, "Deploy the page")

			for _, want := range tt.want {
				require.Contains(t, log, want)
			}
		})
	}
}

func TestCrossSite(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")

	w := f.post(t, phone, path, halfHour, "Sec-Fetch-Site", "cross-site")
	require.Equal(t, http.StatusForbidden, w.Code)
	require.False(t, f.isSet())
}

func TestBadForms(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")

	for name, form := range map[string]url.Values{
		"nothing":        {},
		"other answer":   {"answer": {"approve"}},
		"both":           {"answer": {"deny"}, "for": {"30m"}},
		"bad time":       {"for": {"forever"}},
		"no such button": {"for": {"8h"}, "offer": halfHour["offer"]},
		"too much":       {"for": {"30m"}, "offer": halfHour["offer"], "more": {strings.Repeat("x", maxForm)}},
	} {
		require.Equal(t, http.StatusBadRequest, f.post(t, phone, path, form).Code, name)
	}

	require.False(t, f.isSet())
	require.Len(t, f.store.Waiting(), 1)

	require.Equal(t, http.StatusNotFound, f.get(t, phone, "/r/aaaaaaaaaaaaaaaa").Code)
	require.Equal(t, http.StatusNotFound, f.get(t, phone, "/r/x").Code)
	require.Equal(t, http.StatusNotFound, f.get(t, phone, "/nothing").Code)
	require.Equal(t, http.StatusNotFound, f.post(t, phone, "/close", url.Values{"device": {"nGone"}, "attr": {"custom:jitDeploy"}}).Code)
}

func TestIndex(t *testing.T) {
	f := newFixture(t)
	require.Contains(t, f.get(t, phone, "/").Body.String(), "Nothing is waiting")

	path := f.ask(t, "Deploy the page")
	// From before a restart.
	f.api.Set("nBox", "custom:jitElevated", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})

	body := f.get(t, phone, "/").Body.String()
	require.Contains(t, body, path)
	require.Contains(t, body, "Close now")

	// Only what this person may answer.
	body = f.get(t, juniors, "/").Body.String()
	require.NotContains(t, body, path)
	require.Contains(t, body, "Close now")

	f.api.Refuse(http.MethodGet, "down")

	before := f.reads.Load()
	body = f.get(t, phone, "/").Body.String()
	require.Contains(t, body, path)
	require.Contains(t, body, "cannot read")
	require.Equal(t, before+1, f.reads.Load(), "one device, whatever it may ask for")
}

// After a restart only the policy says that this may be open.
func TestDeviceThatCannotBeLookedUp(t *testing.T) {
	f := newFixture(t)
	f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})
	f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[0].Err = errors.New("no answer") })

	require.Contains(t, f.get(t, phone, "/").Body.String(), "may be too short")
	require.Equal(t, http.StatusBadGateway, f.post(t, phone, "/close", closeDeploy).Code)
}

// It must not keep others open.
func TestCloseWhileAnotherDeviceCannotBeLookedUp(t *testing.T) {
	f := newFixture(t)
	f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})
	f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[3].Err = errors.New("no answer") })

	index := f.get(t, phone, "/").Body.String()
	require.Contains(t, index, "may be too short")
	require.Contains(t, index, "Close now")
	require.Equal(t, http.StatusSeeOther, f.post(t, phone, "/close", closeDeploy).Code)
	require.False(t, f.isSet())
}

// What waits must be there also when Tailscale does not answer.
func TestIndexDoesNotWaitForTailscale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.ask(t, "Deploy")
		f.api.Lose(http.MethodGet, true)
		f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[3].Caps = n.Peers[0].Caps })

		before := f.reads.Load()
		start := time.Now()
		body := f.get(t, phone, "/").Body.String()

		require.Less(t, time.Since(start), 30*time.Second)
		require.Contains(t, body, "box asks for")
		require.Contains(t, body, "cannot read")
		require.EqualValues(t, 1, f.reads.Load()-before, "no time is left for the second device")
	})
}

func TestClose(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)

	f.api.Refuse(http.MethodDelete, "down")

	w := f.post(t, tablet, "/close", closeDeploy)
	require.Equal(t, http.StatusBadGateway, w.Code)
	require.Contains(t, w.Body.String(), "still open")

	f.api.Refuse(http.MethodDelete, "")
	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, "/close", closeDeploy).Code)
	require.False(t, f.isSet())
	require.Contains(t, f.get(t, phone, path).Body.String(), "is over")
}

// Somebody else has closed it by then, so it is wrong to say that it is open.
func TestCloseWithARightThatWentAway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})

		second := make(chan *httptest.ResponseRecorder, 1)
		f.meanwhile = func() {
			go func() { second <- f.post(t, phone, "/close", closeDeploy) }()

			synctest.Wait()
			f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[1].Caps = nil })
		}

		require.Equal(t, http.StatusSeeOther, f.post(t, tablet, "/close", closeDeploy).Code)
		require.False(t, f.isSet())

		w := <-second
		require.Equal(t, http.StatusConflict, w.Code)
		require.Contains(t, w.Body.String(), "no longer allows")
		require.NotContains(t, w.Body.String(), "still open")
	})
}

func TestCloseThatMayHaveFailed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		path := f.ask(t, "Deploy the page")
		require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)

		f.api.Lose(http.MethodDelete, true)
		f.api.Refuse(http.MethodGet, "down")

		w := f.post(t, tablet, "/close", closeDeploy)
		require.Equal(t, http.StatusBadGateway, w.Code)
		require.Contains(t, w.Body.String(), "cannot tell")
		require.NotContains(t, w.Body.String(), "still open")
	})
}

// The policy takes back the offer, not what is open. Who could approve it can
// still see and close it, and nobody else.
func TestCloseWithoutAnOffer(t *testing.T) {
	for name, caps := range map[string]tailcfg.PeerCapMap{
		"no grant":          nil,
		"level gone":        {policy.Cap: {`{"request":{"elevated":{"attr":"custom:jitElevated","opens":"Orders","max":"8h"}}}`}},
		"another attribute": {policy.Cap: {`{"request":{"deploy":{"attr":"custom:jitNew","opens":"Orders","max":"8h"}}}`}},
		"malformed":         {policy.Cap: {`{"request":"deploy"}`}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			path := f.ask(t, "Deploy the page")
			require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)

			f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[0].Caps = caps })

			body := f.get(t, tablet, "/").Body.String()
			require.Contains(t, body, "Root on web &amp; db")
			require.Contains(t, body, "Close now")
			require.NotContains(t, f.get(t, juniors, "/").Body.String(), "Close now")

			require.Equal(t, http.StatusNotFound, f.post(t, juniors, "/close", closeDeploy).Code)
			require.True(t, f.isSet())

			require.Equal(t, http.StatusSeeOther, f.post(t, tablet, "/close", closeDeploy).Code)
			require.False(t, f.isSet())
			require.NotContains(t, f.get(t, tablet, "/").Body.String(), "Close now")
			require.Contains(t, f.get(t, phone, path).Body.String(), "is over")
		})
	}
}

// The policy gave the level another attribute while the old one was open. Each
// button closes what its card shows.
func TestCloseOneOfTwo(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)

	f.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[0].Caps = tailcfg.PeerCapMap{policy.Cap: {
			`{"request":{"deploy":{"attr":"custom:jitNew","opens":"More","max":"2h"}}}`,
		}}
	})
	f.api.Set("nBox", "custom:jitNew", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})

	for _, card := range regexp.MustCompile(`<form.*?</form>`).FindAllString(f.get(t, phone, "/").Body.String(), -1) {
		if strings.Contains(card, "Root on web") {
			require.Equal(t, http.StatusSeeOther, f.tap(t, phone, "/close", card, url.Values{}).Code)
		}
	}

	_, isOn := f.api.Attribute("nBox", "custom:jitNew")
	require.True(t, isOn)
	require.False(t, f.isSet())
}

// What a form names is closed only if the caller may close it.
func TestCloseSomethingElse(t *testing.T) {
	f := newFixture(t)
	other := tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)}

	for _, attr := range []string{"custom:jitSpare", "custom:other"} {
		f.api.Set("nBox", attr, other)

		require.Equal(t, http.StatusNotFound, f.post(t, phone, "/close", url.Values{"device": {"nBox"}, "attr": {attr}}).Code)

		_, isOn := f.api.Attribute("nBox", attr)
		require.True(t, isOn)
	}
}

// What the policy calls an attribute now decides who may close it.
func TestCloseAfterTheLevelWasRenamed(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)

	f.tailnet.Update(func(n *tailscaletest.Tailnet) {
		n.Peers[0].Caps = tailcfg.PeerCapMap{policy.Cap: {
			`{"request":{"elevated":{"attr":"custom:jitDeploy","opens":"All","max":"2h"}}}`,
		}}
		n.Peers[2].Caps = tailcfg.PeerCapMap{policy.Cap: {`{"approve":["deploy"]}`}}
	})

	require.NotContains(t, f.get(t, tablet, "/").Body.String(), "Close now")
	require.Equal(t, http.StatusNotFound, f.post(t, tablet, "/close", closeDeploy).Code)
	require.True(t, f.isSet())

	require.Contains(t, f.get(t, juniors, "/").Body.String(), "Close now")
	require.Equal(t, http.StatusSeeOther, f.post(t, juniors, "/close", closeDeploy).Code)
	require.False(t, f.isSet())
	require.Contains(t, f.get(t, phone, path).Body.String(), "is over")
}

// writeTimeout is what the server gives an answer. A stream outlives it.
const writeTimeout = 100 * time.Millisecond

// event is one message of a stream.
type event struct{ id, data string }

// listen opens the stream that the page at path connects to, as the browser on
// the phone does.
func (f *fixture) listen(t testing.TB, path string, headers ...string) (string, <-chan event) {
	t.Helper()

	connect := regexp.MustCompile(`hx-sse:connect="([^"]+)"`).FindStringSubmatch(f.get(t, phone, path).Body.String())
	require.Len(t, connect, 2)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = phone
		f.ServeHTTP(w, r)
	}))
	srv.Config.WriteTimeout = writeTimeout
	srv.Start()
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	r, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+html.UnescapeString(connect[1]), nil)
	require.NoError(t, err)

	r.Host = host
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}

	resp, err := srv.Client().Do(r) //nolint:gosec // our own test server
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))

	events := make(chan event)

	go func() {
		defer close(events)

		var e event

		for lines := bufio.NewScanner(resp.Body); lines.Scan(); {
			switch name, value, _ := strings.Cut(lines.Text(), ": "); name {
			case "id":
				e.id = value
			case "data":
				e.data += value + "\n"
			case "":
				if e.data != "" {
					select {
					case events <- e:
					case <-ctx.Done():
						return
					}
				}

				e = event{}
			}
		}
	}()

	return connect[1], events
}

func next(t testing.TB, events <-chan event) event {
	t.Helper()

	select {
	case e, ok := <-events:
		require.True(t, ok, "the stream ended")

		return e
	case <-time.After(5 * time.Second):
		require.Fail(t, "no event came")

		return event{}
	}
}

// An open page hears of an answer from elsewhere, and of nothing before it.
func TestRequestStream(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page\nand the rest")
	_, events := f.listen(t, path)

	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, deny).Code)

	e := next(t, events)
	require.Contains(t, e.data, "Denied by Grace")
	require.Contains(t, e.data, "Deploy the page\nand the rest")
	require.NotContains(t, e.data, "<html")
	require.NotContains(t, e.data, "hx-sse:connect")

	// The browser connects again with the page it has.
	_, again := f.listen(t, path, "Last-Event-ID", "old")
	require.Equal(t, e, next(t, again))
}

func TestStreamOutlivesTheWriteTimeout(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	_, events := f.listen(t, path)

	<-time.After(2 * writeTimeout)
	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, deny).Code)
	require.Contains(t, next(t, events).data, "Denied by Grace")
}

func TestIndexStream(t *testing.T) {
	f := newFixture(t)
	_, events := f.listen(t, "/")

	path := f.ask(t, "Deploy the page")
	require.Contains(t, next(t, events).data, path)

	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, deny).Code)
	require.NotContains(t, next(t, events).data, path)
}

// attentiveBrowser passes on what it hears while the stream goes on.
type attentiveBrowser struct {
	*httptest.ResponseRecorder

	heard chan string
}

func (b attentiveBrowser) Write(p []byte) (int, error) {
	b.heard <- string(p)

	return len(p), nil
}

// attend opens the stream of the index, and returns what checks what came since
// the last time. It needs a bubble.
func (f *fixture) attend(t testing.TB) func(want string) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/events", nil)
	r.RemoteAddr = phone
	w := attentiveBrowser{httptest.NewRecorder(), make(chan string, 1000)}

	go f.ServeHTTP(w, r)

	return func(want string) {
		t.Helper()
		synctest.Wait()

		var got strings.Builder
		for len(w.heard) > 0 {
			got.WriteString(<-w.heard)
		}

		require.Contains(t, got.String(), want)
	}
}

// A browser opens few connections to one server, and each tab holds its streams.
func TestIndexHasOneStream(t *testing.T) {
	require.Equal(t, 1, strings.Count(newFixture(t).get(t, phone, "/").Body.String(), "hx-sse:connect"))
}

func TestIndexStreamDoesNotWaitForTailscale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		hears := f.attend(t)

		hears("Nothing is waiting")

		// A close makes the stream ask Tailscale, which does not answer.
		f.api.Lose(http.MethodGet, true)
		require.Equal(t, http.StatusSeeOther, f.post(t, tablet, "/close", closeDeploy).Code)
		synctest.Wait()

		// The ask itself needs an answer.
		f.api.Lose(http.MethodGet, false)

		start := time.Now()
		path := f.ask(t, "Deploy the page")
		hears(path)
		require.Zero(t, time.Since(start))
	})
}

func TestOpenStreamAfterTailscaleFailed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})
		f.api.Refuse(http.MethodGet, "down")

		hears := f.attend(t)
		hears("may be too short")

		f.api.Refuse(http.MethodGet, "")
		time.Sleep(refresh) //nolint:forbidigo // the bubble's clock
		hears("Close now")
	})
}

// What waits for Tailscale must not say more once the right is gone.
func TestOpenStreamChecksRights(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Hour)})
		f.api.Lose(http.MethodGet, true)

		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()

		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/events", nil)
		r.RemoteAddr = phone
		w := httptest.NewRecorder()
		start := time.Now()

		go func() {
			time.Sleep(time.Second) //nolint:forbidigo // the bubble's clock
			f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[1].Caps = nil })
			// It wakes the stream.
			f.post(t, tablet, "/close", closeDeploy)
		}()

		f.ServeHTTP(w, r)
		require.Less(t, time.Since(start), openTimeout)
		require.NotContains(t, w.Body.String(), "Open now")
	})
}

// The list of what is open is live too, but does not ask Tailscale all the time.
func TestOpenStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		path := f.ask(t, "Deploy the page")
		hears := f.attend(t)

		hears("Nothing is open")
		require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, halfHour).Code)
		hears("Close now")
		require.Equal(t, http.StatusSeeOther, f.post(t, tablet, "/close", closeDeploy).Code)
		hears("Nothing is open")

		// From before a restart, so no request changes when it is closed.
		f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(20 * time.Minute)})
		time.Sleep(reread + refresh) //nolint:forbidigo // the bubble's clock
		hears("Close now")
		require.Equal(t, http.StatusSeeOther, f.post(t, tablet, "/close", closeDeploy).Code)
		hears("Nothing is open")

		f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(20 * time.Minute)})
		time.Sleep(reread + refresh) //nolint:forbidigo // the bubble's clock
		hears("Close now")

		before := f.reads.Load()

		time.Sleep(15 * time.Minute) //nolint:forbidigo // the bubble's clock
		hears("Nothing is open")
		require.LessOrEqual(t, f.reads.Load()-before, int64(3))
	})
}

func TestOpenStreamHearsOfAChangeWhileItReads(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		path := f.ask(t, "Deploy the page")
		f.meanwhile = func() { require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, halfHour).Code) }
		f.attend(t)("Close now")
	})
}

// What has ended leaves the list at the next look, also if Tailscale is not
// asked again until much later.
func TestOpenStreamKnowsTheEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(time.Minute)})
		hears := f.attend(t)
		hears("Close now")

		before := f.reads.Load()

		time.Sleep(time.Minute + refresh) //nolint:forbidigo // the bubble's clock
		hears("Nothing is open")
		require.Equal(t, before, f.reads.Load())
	})
}

// busyBrowser lets something happen while it takes its first event.
type busyBrowser struct {
	*httptest.ResponseRecorder

	meanwhile func()
}

func (b *busyBrowser) Flush() {
	if meanwhile := b.meanwhile; meanwhile != nil {
		b.meanwhile = nil
		meanwhile()
	}
}

func TestStreamHearsOfAChangeWhileItWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		path := f.ask(t, "Deploy the page")

		ctx, cancel := context.WithCancel(t.Context())
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path+"/events", nil)
		r.RemoteAddr = phone
		w := &busyBrowser{ResponseRecorder: httptest.NewRecorder(), meanwhile: func() {
			require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, deny).Code)
		}}

		go f.ServeHTTP(w, r)

		// No time passes, so this is not the regular look.
		synctest.Wait()
		cancel()
		synctest.Wait()
		require.Contains(t, w.Body.String(), "Denied by Grace")
	})
}

// deafBrowser keeps the connection, but reads nothing from it.
type deafBrowser struct{ net.Conn }

func (deafBrowser) Header() http.Header { return http.Header{} }
func (deafBrowser) WriteHeader(int)     {}
func (deafBrowser) Flush()              {}

func TestStreamEndsWhenTheBrowserDoesNotRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+f.ask(t, "Deploy the page")+"/events", nil)
		r.RemoteAddr = phone

		server, browser := net.Pipe()
		defer browser.Close()

		ended := make(chan struct{})

		go func() {
			defer close(ended)

			f.ServeHTTP(deafBrowser{server}, r)
		}()

		select {
		case <-ended:
		case <-time.After(5 * time.Minute):
			require.Fail(t, "it still waits for the browser")
		}
	})
}

// A right that is gone ends the stream, before it says more. That includes the
// right to this level alone.
func TestStreamChecksRights(t *testing.T) {
	for name, caps := range map[string]tailcfg.PeerCapMap{
		"no grant":      nil,
		"another level": {policy.Cap: {`{"approve":["elevated"]}`}},
	} {
		t.Run(name, func(t *testing.T) { streamChecksRights(t, caps) })
	}
}

func streamChecksRights(t *testing.T, caps tailcfg.PeerCapMap) {
	t.Helper()

	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	connect, events := f.listen(t, path)

	f.tailnet.Update(func(n *tailscaletest.Tailnet) { n.Peers[1].Caps = caps })
	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, deny).Code)

	select {
	case e, ok := <-events:
		require.False(t, ok, "heard %v", e)
	case <-time.After(5 * time.Second):
		require.Fail(t, "the stream stayed open")
	}

	for _, from := range []string{phone, tagged, nobody, juniors} {
		require.Equal(t, http.StatusForbidden, f.get(t, from, html.UnescapeString(connect)).Code, from)
	}
}

package page

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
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
}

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
	log := slog.New(slog.DiscardHandler)

	reader, err := policy.NewReader(f.tailnet, log)
	require.NoError(t, err)

	ts, err := access.NewTailscale(access.TailscaleConfig{HTTP: f.api.Client()})
	require.NoError(t, err)

	f.store, err = access.New(access.Config{
		Attributes: ts, Offers: reader, Notifier: quiet{}, Registerer: prometheus.NewRegistry(), Log: log,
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

func (f *fixture) get(t testing.TB, from, path string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()

	return f.do(t, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+host+path, nil), from, headers...)
}

func (f *fixture) post(t testing.TB, from, path string, form url.Values, headers ...string) *httptest.ResponseRecorder {
	t.Helper()

	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "same-origin")

	return f.do(t, r, from, headers...)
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
	halfHour = url.Values{"for": {"30m"}}
	deny     = url.Values{"answer": {"deny"}}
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

	require.Equal(t, 2, found, "a stylesheet and a script")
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
	require.Contains(t, body, "Nothing was opened")
	require.Contains(t, body, tailscaletest.PlanRefusal)
	// For another try.
	require.Contains(t, body, "30 min</button>")
}

func TestApproveThatCannotBeUndone(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	f.api.Refuse(http.MethodGet, "down")
	f.api.Refuse(http.MethodDelete, "down")

	w := f.post(t, phone, path, halfHour)
	require.Equal(t, http.StatusBadGateway, w.Code)
	require.Contains(t, w.Body.String(), "may be open")
	require.NotContains(t, w.Body.String(), "Nothing was opened")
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
			require.Equal(t, http.StatusForbidden, f.post(t, from, "/close", url.Values{"device": {"nBox"}, "level": {"deploy"}}).Code)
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
		"no such button": {"for": {"8h"}},
	} {
		require.Equal(t, http.StatusBadRequest, f.post(t, phone, path, form).Code, name)
	}

	require.False(t, f.isSet())
	require.Len(t, f.store.Waiting(), 1)

	require.Equal(t, http.StatusNotFound, f.get(t, phone, "/r/aaaaaaaaaaaaaaaa").Code)
	require.Equal(t, http.StatusNotFound, f.get(t, phone, "/r/x").Code)
	require.Equal(t, http.StatusNotFound, f.get(t, phone, "/nothing").Code)
	require.Equal(t, http.StatusNotFound, f.post(t, phone, "/close", url.Values{"device": {"nGone"}, "level": {"deploy"}}).Code)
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
	body = f.get(t, phone, "/").Body.String()
	require.Contains(t, body, path)
	require.Contains(t, body, "cannot read")
}

func TestClose(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")
	require.Equal(t, http.StatusSeeOther, f.post(t, phone, path, halfHour).Code)

	form := url.Values{"device": {"nBox"}, "level": {"deploy"}}

	f.api.Refuse(http.MethodDelete, "down")

	w := f.post(t, tablet, "/close", form)
	require.Equal(t, http.StatusBadGateway, w.Code)
	require.Contains(t, w.Body.String(), "still open")

	f.api.Refuse(http.MethodDelete, "")
	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, "/close", form).Code)
	require.False(t, f.isSet())
	require.Contains(t, f.get(t, phone, path).Body.String(), "is over")
}

// An open page asks for news and is left alone while there is none.
func TestPolling(t *testing.T) {
	f := newFixture(t)
	path := f.ask(t, "Deploy the page")

	partial := []string{"HX-Request", "true", "HX-Request-Type", "partial"}
	require.Contains(t, f.get(t, phone, path).Body.String(), path+"?seen=waiting")
	require.Equal(t, http.StatusNoContent, f.get(t, phone, path+"?seen=waiting", partial...).Code)

	require.Equal(t, http.StatusSeeOther, f.post(t, tablet, path, deny).Code)

	w := f.get(t, phone, path+"?seen=waiting", partial...)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), "Denied by Grace")
	require.NotContains(t, w.Body.String(), "<html")
}

func TestPollingIndex(t *testing.T) {
	f := newFixture(t)
	partial := []string{"HX-Request", "true", "HX-Request-Type", "partial"}

	require.Equal(t, http.StatusNoContent, f.get(t, phone, "/waiting?seen=", partial...).Code)

	path := f.ask(t, "Deploy the page")

	w := f.get(t, phone, "/waiting?seen=", partial...)
	require.Equal(t, http.StatusOK, w.Code)
	require.Contains(t, w.Body.String(), path)
	require.Equal(t, http.StatusNoContent, f.get(t, phone, "/waiting?seen="+strings.TrimPrefix(path, "/r/"), partial...).Code)
}

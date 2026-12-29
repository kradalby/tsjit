package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kradalby/tsjit/tailscaletest"
)

func newTailscale(t testing.TB, api *tailscaletest.API) *Tailscale {
	t.Helper()

	ts, err := NewTailscale(TailscaleConfig{HTTP: api.Client()})
	require.NoError(t, err)

	return ts
}

func TestTailscaleSetGetDelete(t *testing.T) {
	var api tailscaletest.API

	ts := newTailscale(t, &api)
	until := time.Now().Add(time.Hour).Truncate(time.Second)

	require.NoError(t, ts.Set(t.Context(), "n1", "custom:jitDeploy", until, "Ada: "+strings.Repeat("ø", 300)))

	set, ok := api.Attribute("n1", "custom:jitDeploy")
	require.True(t, ok)
	require.Equal(t, true, set.Value)
	require.True(t, set.Expiry.Equal(until))
	require.Len(t, []rune(set.Comment), 200)

	got, err := ts.Get(t.Context(), "n1")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.True(t, got["custom:jitDeploy"].Equal(until))

	require.NoError(t, ts.Delete(t.Context(), "n1", "custom:jitDeploy"))

	got, err = ts.Get(t.Context(), "n1")
	require.NoError(t, err)
	require.Empty(t, got)
}

// Only attributes of tsjit, and only those that open something.
func TestTailscaleGetFilters(t *testing.T) {
	var api tailscaletest.API

	api.Set("n1", "custom:other", tailscaletest.Attribute{Value: true})
	api.Set("n1", "custom:jitOff", tailscaletest.Attribute{Value: false})
	api.Set("n1", "custom:jitEndless", tailscaletest.Attribute{Value: true})

	got, err := newTailscale(t, &api).Get(t.Context(), "n1")
	require.NoError(t, err)
	require.Equal(t, map[Attribute]time.Time{"custom:jitEndless": {}}, got)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A device that left the tailnet must not look like an error for as long as it
// had access.
func TestTailscaleGetWithoutTheDevice(t *testing.T) {
	ts, err := NewTailscale(TailscaleConfig{HTTP: &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.WriteString(`{"message":"not found"}`)

		return w.Result(), nil
	})}})
	require.NoError(t, err)

	got, err := ts.Get(t.Context(), "n1")
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestTailscaleSetNeedsAnEnd(t *testing.T) {
	var api tailscaletest.API

	ts := newTailscale(t, &api)

	require.ErrorIs(t, ts.Set(t.Context(), "n1", "custom:jitDeploy", time.Time{}, ""), ErrInvalid)
	require.ErrorIs(t, ts.Set(t.Context(), "n1", "custom:jitDeploy", time.Now().Add(-time.Second), ""), ErrInvalid)

	_, ok := api.Attribute("n1", "custom:jitDeploy")
	require.False(t, ok)
}

func TestTailscaleRefusalKeepsItsWords(t *testing.T) {
	var api tailscaletest.API

	api.Refuse(http.MethodPost, tailscaletest.PlanRefusal)

	err := newTailscale(t, &api).Set(t.Context(), "n1", "custom:jitDeploy", time.Now().Add(time.Hour), "")
	require.ErrorContains(t, err, tailscaletest.PlanRefusal)
}

func TestNewTailscaleNeedsCredentials(t *testing.T) {
	_, err := NewTailscale(TailscaleConfig{ClientID: "id"})
	require.ErrorIs(t, err, ErrInvalid)

	_, err = NewTailscale(TailscaleConfig{ClientID: "id", ClientSecret: "secret", BaseURL: "://"})
	require.Error(t, err)
}

// The login has no caller whose time could run out. If it hangs, all answers
// wait behind this one, and so does "Close now".
func TestTailscaleLoginDoesNotHang(t *testing.T) {
	was := http.DefaultTransport

	defer func() { http.DefaultTransport = was }()

	http.DefaultTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		<-r.Context().Done()

		return nil, r.Context().Err()
	})

	synctest.Test(t, func(t *testing.T) {
		ts, err := NewTailscale(TailscaleConfig{ClientID: "id", ClientSecret: "secret"})
		require.NoError(t, err)

		start := time.Now()

		require.Error(t, ts.Delete(t.Context(), "n1", "custom:jitDeploy"))
		require.LessOrEqual(t, time.Since(start), apiTimeout)
	})
}

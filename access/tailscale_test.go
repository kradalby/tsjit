package access

import (
	"context"
	"net/http"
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
	api.Linger(time.Hour)
	api.Set("n1", "custom:jitEnded", tailscaletest.Attribute{Value: true, Expiry: time.Now()})

	got, err := newTailscale(t, &api).Get(t.Context(), "n1")
	require.NoError(t, err)
	require.Equal(t, map[Attribute]time.Time{"custom:jitEndless": {}}, got)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A device that left the tailnet must not look like an error for as long as it
// had access.
func TestTailscaleGetWithoutTheDevice(t *testing.T) {
	var api tailscaletest.API

	api.Leave("n1")

	got, err := newTailscale(t, &api).Get(t.Context(), "n1")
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

// transport takes the place of the network.
func transport(t *testing.T, f roundTrip) {
	t.Helper()

	was := http.DefaultTransport
	http.DefaultTransport = f

	t.Cleanup(func() { http.DefaultTransport = was })
}

// The login has no caller whose time could run out. If it hangs, all answers
// wait behind this one, and so does "Close now".
func TestTailscaleLoginDoesNotHang(t *testing.T) {
	transport(t, func(r *http.Request) (*http.Response, error) {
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

// Who waits for the login of somebody else can give up. Nothing is set after
// that.
func TestTailscaleCallerGivesUpOnTheLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var api tailscaletest.API

		login := make(chan struct{})

		transport(t, func(r *http.Request) (*http.Response, error) {
			if strings.HasSuffix(r.URL.Path, "/oauth/token") {
				<-login
			}

			return api.RoundTrip(r)
		})

		ts, err := NewTailscale(TailscaleConfig{ClientID: "id", ClientSecret: "secret"})
		require.NoError(t, err)

		go func() { _, _ = ts.Get(t.Context(), "n1") }()

		synctest.Wait()

		// Not a timeout: the bubble's clock stops while oauth2 holds its mutex.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, ts.Set(ctx, "n1", "custom:jitDeploy", time.Now().Add(time.Hour), ""), context.Canceled)

		close(login)
		synctest.Wait()

		_, isOn := api.Attribute("n1", "custom:jitDeploy")
		require.False(t, isOn)
	})
}

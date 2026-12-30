package policy

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/tailscaletest"
)

func tailnet() *tailscaletest.Tailnet {
	return &tailscaletest.Tailnet{Peers: []tailscaletest.Peer{
		{
			Addr: "100.64.0.1", ID: "nBox", Name: "box", Tags: []string{"tag:dev"},
			Caps: caps(`{"request":{"deploy":` + deployJSON + `}}`),
		},
		{
			Addr: "100.64.0.2", ID: "nPhone", Name: "phone", UserID: 1, User: "Ada",
			Caps: caps(`{"approve":["deploy"]}`),
		},
		{
			Addr: "100.64.0.3", ID: "nServer", Name: "server", Tags: []string{"tag:server"},
			Caps: caps(`{"approve":["deploy"]}`),
		},
		{Addr: "100.64.0.4", ID: "nBroken", Name: "broken", UserID: 1, User: "Ada", Caps: caps(`{"approve":"deploy"}`)},
		{Addr: "100.64.0.5", ID: "nOther", Name: "other", UserID: 2, User: "Eve"},
	}}
}

func newReader(t testing.TB, n Tailnet) *Reader {
	t.Helper()

	r, err := NewReader(n, slog.New(slog.DiscardHandler))
	require.NoError(t, err)

	return r
}

func TestIdentify(t *testing.T) {
	r := newReader(t, tailnet())

	box, err := r.Identify(t.Context(), "100.64.0.1:4711")
	require.NoError(t, err)
	require.Equal(t, access.Device{ID: "nBox", Name: "box", Addr: box.Device.Addr}, box.Device)
	require.Equal(t, "100.64.0.1", box.Device.Addr.String())
	require.Equal(t, deploy, box.Request["deploy"])
	require.False(t, box.MayApprove("deploy"))

	phone, err := r.Identify(t.Context(), "100.64.0.2:4711")
	require.NoError(t, err)
	require.Equal(t, access.Person{ID: 1, Name: "Ada", Node: "nPhone", Addr: phone.Device.Addr}, phone.Person)
	require.True(t, phone.MayApprove("deploy"))
	require.False(t, phone.MayApprove("critical"))
	require.True(t, phone.IsApprover())

	// A tagged device is nobody's hand, whatever the policy says.
	server, err := r.Identify(t.Context(), "100.64.0.3:4711")
	require.NoError(t, err)
	require.False(t, server.MayApprove("deploy"))
	require.False(t, server.IsApprover())
	require.Zero(t, server.Person)
}

func TestIdentifyRefuses(t *testing.T) {
	n := tailnet()
	r := newReader(t, n)

	for _, addr := range []string{"100.64.0.4:4711", "100.64.0.99:4711", "", "nonsense"} {
		_, err := r.Identify(t.Context(), addr)
		require.ErrorIs(t, err, access.ErrNotAllowed, addr)
	}

	n.Err = errors.New("tailscaled is gone")
	_, err := r.Identify(t.Context(), "100.64.0.1:4711")
	require.ErrorIs(t, err, access.ErrNotAllowed)
}

func TestOffer(t *testing.T) {
	n := tailnet()
	r := newReader(t, n)

	box, err := r.Identify(t.Context(), "100.64.0.1:4711")
	require.NoError(t, err)

	got, err := r.Offer(t.Context(), box.Device, "deploy")
	require.NoError(t, err)
	require.Equal(t, deploy, got)

	_, err = r.Offer(t.Context(), box.Device, "critical")
	require.ErrorIs(t, err, access.ErrNotAllowed)

	// Another device has the address now.
	n.Peers[0].ID = "nNew"
	_, err = r.Offer(t.Context(), box.Device, "deploy")
	require.ErrorIs(t, err, access.ErrNotAllowed)
}

func TestMayAnswer(t *testing.T) {
	n := tailnet()
	r := newReader(t, n)

	phone, err := r.Identify(t.Context(), "100.64.0.2:4711")
	require.NoError(t, err)
	require.NoError(t, r.MayAnswer(t.Context(), phone.Person, "deploy"))
	require.ErrorIs(t, r.MayAnswer(t.Context(), phone.Person, "critical"), access.ErrNotAllowed)
	require.ErrorIs(t, r.MayAnswer(t.Context(), access.Person{}, "deploy"), access.ErrNotAllowed)

	// Another person, or another device, has the address now.
	n.Peers[1].UserID = 2
	require.ErrorIs(t, r.MayAnswer(t.Context(), phone.Person, "deploy"), access.ErrNotAllowed)

	n.Peers[1].UserID, n.Peers[1].ID = 1, "nNew"
	require.ErrorIs(t, r.MayAnswer(t.Context(), phone.Person, "deploy"), access.ErrNotAllowed)
}

func TestAskers(t *testing.T) {
	n := tailnet()
	r := newReader(t, n)

	got, err := r.Askers(t.Context())
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "box", got[0].Device.Name)

	// One that cannot be looked up may ask for something too.
	n.Peers[4].Err = errors.New("no answer")
	got, err = r.Askers(t.Context())
	require.ErrorContains(t, err, "no answer")
	require.Len(t, got, 1)

	// Without the list, nobody may think that nothing is open.
	n.Err = errors.New("tailscaled is gone")
	_, err = r.Askers(t.Context())
	require.ErrorIs(t, err, n.Err)
}

package page

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kradalby/tsjit/access"
)

func TestDiscord(t *testing.T) {
	var got string

	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)

		w.WriteHeader(status)
	}))
	defer srv.Close()

	d, err := NewDiscord(srv.URL+"/secret", "https://tsjit.example.ts.net")
	require.NoError(t, err)

	r := access.Request{ID: "abc", Device: access.Device{Name: "box"}, Level: "deploy", Reason: "@everyone look"}
	require.NoError(t, d.Notify(t.Context(), r))
	// Never the reason, and nobody is pinged.
	require.JSONEq(t, `{
		"content": "box asks for deploy. https://tsjit.example.ts.net/r/abc",
		"allowed_mentions": {"parse": []}
	}`, got)

	status = http.StatusTooManyRequests
	require.ErrorContains(t, d.Notify(t.Context(), r), "429")

	// The webhook's address is a secret, and errors are logged.
	srv.Close()

	err = d.Notify(t.Context(), r)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
}

func TestNewDiscordChecksTheAddress(t *testing.T) {
	for _, u := range []string{"", "discord.com/api", "ftp://x"} {
		_, err := NewDiscord(u, "https://x")
		require.ErrorIs(t, err, access.ErrInvalid, u)
	}
}

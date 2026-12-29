package config

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func set(t *testing.T, change map[string]string) {
	t.Helper()

	// What the developer has set must not count. Setenv puts it back.
	for _, v := range os.Environ() {
		if name, value, _ := strings.Cut(v, "="); strings.HasPrefix(name, prefix) {
			t.Setenv(name, value)
			require.NoError(t, os.Unsetenv(name))
		}
	}

	dir := t.TempDir()
	file := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

		return path
	}

	env := map[string]string{
		"TSJIT_BASE_URL":                     "https://tsjit.example.ts.net",
		"TSJIT_STATE_DIR":                    dir,
		"TSJIT_TAILSCALE_CLIENT_ID":          "id",
		"TSJIT_TAILSCALE_CLIENT_SECRET_FILE": file("secret", "s3cret\n"),
		"TSJIT_DISCORD_WEBHOOK_FILE":         file("webhook", " https://discord.example/x \n"),
	}
	maps.Copy(env, change)

	for k, v := range env {
		t.Setenv(k, v)
	}
}

func TestLoad(t *testing.T) {
	set(t, nil)

	c, err := Load()
	require.NoError(t, err)
	require.Equal(t, "tsjit", c.Hostname)
	require.Equal(t, "127.0.0.1:8443", c.ListenAddr)
	require.Equal(t, "https://tsjit.example.ts.net:8443", c.APIURL())
	require.Equal(t, "s3cret", c.TailscaleClientSecret)
	require.Equal(t, "https://discord.example/x", c.DiscordWebhook)
	require.False(t, c.APIPlain)
}

func TestLoadOverrides(t *testing.T) {
	set(t, map[string]string{
		"TSJIT_HOSTNAME": "jit", "TSJIT_API_PLAIN": "true", "TSJIT_BASE_URL": "http://jit",
		"TSJIT_CONTROL_URL": "http://headscale", "TSJIT_TAILSCALE_API_URL": "http://fake",
	})

	c, err := Load()
	require.NoError(t, err)
	require.Equal(t, "jit", c.Hostname)
	require.True(t, c.APIPlain)
	require.Equal(t, "http://jit:8443", c.APIURL())
	require.Equal(t, "http://headscale", c.ControlURL)
	require.Equal(t, "http://fake", c.TailscaleAPIURL)
}

// The page can have TLS from somewhere else than the API, or none.
func TestAPIURL(t *testing.T) {
	for _, tt := range []struct {
		base  string
		plain bool
		want  string
	}{
		{"https://jit", false, "https://jit:8443"},
		{"https://jit", true, "http://jit:8443"},
		{"http://jit", false, "https://jit:8443"},
		{"http://jit", true, "http://jit:8443"},
	} {
		c := Config{BaseURL: tt.base, APIPlain: tt.plain}
		require.Equal(t, tt.want, c.APIURL())
	}
}

func TestLoadRefuses(t *testing.T) {
	for name, change := range map[string]map[string]string{
		"misspelled variable": {"TSJIT_BASEURL": "x"},
		"no base URL":         {"TSJIT_BASE_URL": ""},
		"path in base URL":    {"TSJIT_BASE_URL": "https://x/"},
		"port in base URL":    {"TSJIT_BASE_URL": "https://x:1"},
		"no state directory":  {"TSJIT_STATE_DIR": ""},
		"no client id":        {"TSJIT_TAILSCALE_CLIENT_ID": ""},
		"no secret":           {"TSJIT_TAILSCALE_CLIENT_SECRET_FILE": ""},
		"missing secret":      {"TSJIT_TAILSCALE_CLIENT_SECRET_FILE": "/nonexistent"},
		"empty webhook":       {"TSJIT_DISCORD_WEBHOOK_FILE": "/dev/null"},
	} {
		t.Run(name, func(t *testing.T) {
			set(t, change)

			_, err := Load()
			require.ErrorIs(t, err, ErrInvalid)
			require.NotContains(t, err.Error(), "s3cret")
		})
	}
}

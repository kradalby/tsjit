// Package config reads the settings from TSJIT_* environment variables. What
// may be asked for, and who approves, is not here: it is in the tailnet policy.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/knadh/koanf/providers/env/v2"
	"github.com/knadh/koanf/v2"
)

// ErrInvalid is wrapped by every complaint about a setting.
var ErrInvalid = errors.New("invalid configuration")

const prefix = "TSJIT_"

// APIAddr is the tailnet port for agents.
const APIAddr = ":8443"

// Config holds the settings.
type Config struct {
	// Hostname is the name of the node on the tailnet.
	Hostname string `koanf:"hostname"`
	// ListenAddr is a local address, which kra/web needs. It serves nothing:
	// a local caller has no identity.
	ListenAddr string `koanf:"listen_addr"`
	// StateDir holds the tailnet node's state.
	StateDir string `koanf:"state_dir"`
	// BaseURL is where people find the page.
	BaseURL string `koanf:"base_url"`
	// AuthKeyFile is used for the first login only.
	AuthKeyFile string `koanf:"auth_key_file"`
	// ControlURL is empty for Tailscale.
	ControlURL string `koanf:"control_url"`
	// APIPlain serves the agents' port without TLS, for a control server that
	// issues no certificates.
	APIPlain bool `koanf:"api_plain"`

	// TailscaleAPIURL is empty for Tailscale.
	TailscaleAPIURL           string `koanf:"tailscale_api_url"`
	TailscaleClientID         string `koanf:"tailscale_client_id"`
	TailscaleClientSecretFile string `koanf:"tailscale_client_secret_file"`
	DiscordWebhookFile        string `koanf:"discord_webhook_file"`

	// TailscaleClientSecret and DiscordWebhook come from their files.
	TailscaleClientSecret string `koanf:"-"`
	DiscordWebhook        string `koanf:"-"`
}

// APIURL is where agents find the API.
func (c *Config) APIURL() string {
	scheme := "https://"
	if c.APIPlain {
		scheme = "http://"
	}

	_, host, _ := strings.Cut(c.BaseURL, "://")

	return scheme + host + APIAddr
}

// Load reads and checks the settings.
func Load() (*Config, error) {
	k := koanf.New(".")

	if err := k.Load(env.Provider(".", env.Opt{
		Prefix: prefix,
		TransformFunc: func(key, value string) (string, any) {
			return strings.ToLower(strings.TrimPrefix(key, prefix)), value
		},
	}), nil); err != nil {
		return nil, fmt.Errorf("reading environment: %w", err)
	}

	c := Config{Hostname: "tsjit", ListenAddr: "127.0.0.1:8443"}

	if err := k.UnmarshalWithConf("", &c, koanf.UnmarshalConf{DecoderConfig: &mapstructure.DecoderConfig{
		// A misspelled setting must not count as absent.
		ErrorUnused:      true,
		WeaklyTypedInput: true,
	}}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}

	return &c, nil
}

func (c *Config) check() error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || u.Port() != "" || (u.Scheme != "https" && u.Scheme != "http") ||
		c.BaseURL != u.Scheme+"://"+u.Host {
		return fmt.Errorf("%sBASE_URL %q, want for example https://tsjit.example.ts.net", prefix, c.BaseURL)
	}

	for name, value := range map[string]string{
		"HOSTNAME": c.Hostname, "LISTEN_ADDR": c.ListenAddr, "STATE_DIR": c.StateDir,
		"TAILSCALE_CLIENT_ID": c.TailscaleClientID,
	} {
		if value == "" {
			return fmt.Errorf("%s%s is not set", prefix, name)
		}
	}

	if c.TailscaleClientSecret, err = secret("TAILSCALE_CLIENT_SECRET_FILE", c.TailscaleClientSecretFile); err != nil {
		return err
	}

	c.DiscordWebhook, err = secret("DISCORD_WEBHOOK_FILE", c.DiscordWebhookFile)

	return err
}

func secret(name, path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%s%s is not set", prefix, name)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("%s%s: %w", prefix, name, err)
	}

	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s%s: the file is empty", prefix, name)
	}

	return s, nil
}

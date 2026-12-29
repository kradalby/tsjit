// Package serve puts tsjit on the tailnet: the page for people on :443 and
// the API for agents on :8443, so the policy can give each only theirs.
package serve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/kradalby/kra/web"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/api"
	"github.com/kradalby/tsjit/config"
	"github.com/kradalby/tsjit/page"
	"github.com/kradalby/tsjit/policy"
)

var errNoTailnet = errors.New("the tailnet node did not start")

// Handlers are what tsjit serves.
type Handlers struct{ Page, API http.Handler }

// NewHandlers returns the handlers on one store.
func NewHandlers(store *access.Store, reader *policy.Reader, baseURL, apiURL string, log *slog.Logger) (*Handlers, error) {
	p, err := page.New(page.Config{Store: store, Policy: reader, Log: log})
	if err != nil {
		return nil, fmt.Errorf("creating page: %w", err)
	}

	a, err := api.New(api.Config{Store: store, Policy: reader, BaseURL: baseURL, APIURL: apiURL, Log: log})
	if err != nil {
		return nil, fmt.Errorf("creating API: %w", err)
	}

	return &Handlers{Page: p, API: a}, nil
}

// Run joins the tailnet and serves until ctx ends.
func Run(ctx context.Context, cfg *config.Config, reg prometheus.Registerer, log *slog.Logger, verbose bool) error {
	attributes, err := access.NewTailscale(access.TailscaleConfig{
		ClientID: cfg.TailscaleClientID, ClientSecret: cfg.TailscaleClientSecret, BaseURL: cfg.TailscaleAPIURL,
	})
	if err != nil {
		return fmt.Errorf("creating Tailscale API client: %w", err)
	}

	discord, err := page.NewDiscord(cfg.DiscordWebhook, cfg.BaseURL)
	if err != nil {
		return fmt.Errorf("creating Discord client: %w", err)
	}

	// The handlers need the node, and the node needs a handler. Nothing calls
	// it before ListenAndServe.
	var h *Handlers

	k, err := web.NewServer(
		web.ServerConfig{
			Hostname: cfg.Hostname, LocalAddr: cfg.ListenAddr, AuthKeyPath: cfg.AuthKeyFile, EnableTailscale: true,
		},
		web.WithLogger(log),
		web.WithVerbose(verbose),
		web.WithControlURL(cfg.ControlURL),
		web.WithTailscaleStateDir(cfg.StateDir),
		web.WithoutOpsHandlers(),
		web.WithTailnetHostCheck(),
		web.WithTailnetListener(web.TailnetListener{
			Addr:    config.APIAddr,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.API.ServeHTTP(w, r) }),
			Plain:   cfg.APIPlain,
		}),
	)
	if err != nil {
		return fmt.Errorf("creating server: %w", err)
	}

	node := k.TailscaleLocalClient()
	if node == nil {
		return errNoTailnet
	}

	reader, err := policy.NewReader(node, log)
	if err != nil {
		return fmt.Errorf("creating policy reader: %w", err)
	}

	store, err := access.New(access.Config{
		Attributes: attributes, Rights: reader, Notifier: discord, Registerer: reg, Log: log,
	})
	if err != nil {
		return fmt.Errorf("creating store: %w", err)
	}

	h, err = NewHandlers(store, reader, cfg.BaseURL, cfg.APIURL(), log)
	if err != nil {
		return err
	}

	k.HandleTSOnly("/", h.Page)

	err = k.ListenAndServe(ctx)

	// The server gives open connections a few seconds. An answer may need more.
	store.Stop()

	if err != nil {
		return fmt.Errorf("serving: %w", err)
	}

	return nil
}

// Command tsjit-fake runs tsjit without a tailnet: "demo" shows the page with
// made-up requests, "tailscale" is the Tailscale API that the VM test uses.
// Neither opens anything, and neither is in the package.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/peterbourgon/ff/v4"
	"github.com/peterbourgon/ff/v4/ffhelp"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/errgroup"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/policy"
	"github.com/kradalby/tsjit/serve"
	"github.com/kradalby/tsjit/tailscaletest"
)

const (
	person = "100.64.0.2"
	agent  = "100.64.0.1"

	offers = `{"request":{
		"elevated": {"attr":"custom:jitElevated","opens":"Orders, recipe changes","max":"8h"},
		"critical": {"attr":"custom:jitCritical","opens":"Merge pull requests, control the KVMs","max":"2h"},
		"deploy":   {"attr":"custom:jitDeploy","opens":"Root on web","max":"2h"}}}`
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])

	stop()

	if err != nil {
		fmt.Fprintln(os.Stderr, "tsjit-fake:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	root := &ff.Command{
		Name:        "tsjit-fake",
		Usage:       "tsjit-fake <command>",
		ShortHelp:   "tsjit without a tailnet",
		Subcommands: []*ff.Command{newDemoCmd(), newTailscaleCmd()},
	}

	err := root.ParseAndRun(ctx, args)
	if errors.Is(err, ff.ErrHelp) || errors.Is(err, ff.ErrNoExec) {
		fmt.Fprint(os.Stderr, ffhelp.Command(root.GetSelected()))

		return nil
	}

	return err
}

func newTailscaleCmd() *ff.Command {
	flags := ff.NewFlagSet("tailscale")
	listen := flags.StringLong("listen", "127.0.0.1:8080", "address")

	return &ff.Command{
		Name: "tailscale", Usage: "tsjit-fake tailscale", ShortHelp: "serve the fake Tailscale API, and /discord", Flags: flags,
		Exec: func(ctx context.Context, _ []string) error {
			mux := http.NewServeMux()
			mux.Handle("/", &tailscaletest.API{})
			mux.HandleFunc("POST /discord", func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
				slog.Info("discord", "body", string(b))
				w.WriteHeader(http.StatusNoContent)
			})

			return listenAndServe(ctx, *listen, mux)
		},
	}
}

func newDemoCmd() *ff.Command {
	flags := ff.NewFlagSet("demo")
	listen := flags.StringLong("listen", "127.0.0.1:8080", "address of the page")
	listenAPI := flags.StringLong("listen-api", "127.0.0.1:8081", "address of the API")
	refuse := flags.BoolLong("refuse", "refuse every approval, as Tailscale does on a plan without the feature")

	return &ff.Command{
		Name: "demo", Usage: "tsjit-fake demo", ShortHelp: "serve tsjit with made-up requests", Flags: flags,
		Exec: func(ctx context.Context, _ []string) error {
			h, err := newDemo(ctx, "http://"+*listen, "http://"+*listenAPI, *refuse)
			if err != nil {
				return err
			}

			g, ctx := errgroup.WithContext(ctx)
			g.Go(func() error { return listenAndServe(ctx, *listen, as(person, h.Page)) })
			g.Go(func() error { return listenAndServe(ctx, *listenAPI, as(agent, h.API)) })

			return g.Wait()
		},
	}
}

type silent struct{}

func (silent) Notify(context.Context, access.Request) error { return nil }

func newDemo(ctx context.Context, baseURL, apiURL string, refuse bool) (*serve.Handlers, error) {
	grant := func(v string) tailcfg.PeerCapMap {
		return tailcfg.PeerCapMap{policy.Cap: {tailcfg.RawMessage(v)}}
	}
	tailnet := &tailscaletest.Tailnet{Peers: []tailscaletest.Peer{
		{Addr: agent, ID: "nDevbox", Name: "devbox", Tags: []string{"tag:dev"}, Caps: grant(offers)},
		{Addr: "100.64.0.3", ID: "nAssistant", Name: "assistant", Tags: []string{"tag:dev"}, Caps: grant(offers)},
		{
			Addr: person, ID: "nPhone", Name: "phone", UserID: 1, User: "Demo",
			Caps: grant(`{"approve":["elevated","critical","deploy"]}`),
		},
	}}
	fake := &tailscaletest.API{}
	fake.Set("nAssistant", "custom:jitElevated", tailscaletest.Attribute{Value: true, Expiry: time.Now().Add(95 * time.Minute)})

	if refuse {
		fake.Refuse(http.MethodPost, tailscaletest.PlanRefusal)
		fake.Refuse(http.MethodDelete, tailscaletest.PlanRefusal)
	}

	attributes, err := access.NewTailscale(access.TailscaleConfig{HTTP: fake.Client()})
	if err != nil {
		return nil, fmt.Errorf("creating API client: %w", err)
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	reader, err := policy.NewReader(tailnet, log)
	if err != nil {
		return nil, fmt.Errorf("creating reader: %w", err)
	}

	store, err := access.New(access.Config{
		Attributes: attributes, Rights: reader, Notifier: silent{}, Registerer: prometheus.NewRegistry(), Log: log,
	})
	if err != nil {
		return nil, fmt.Errorf("creating store: %w", err)
	}

	for _, r := range []struct {
		device access.Device
		level  access.Level
		reason access.Reason
	}{
		{
			access.Device{ID: "nDevbox", Name: "devbox", Addr: netip.MustParseAddr(agent)},
			"deploy",
			"Deploy the new landing page",
		},
		{
			access.Device{ID: "nAssistant", Name: "assistant", Addr: netip.MustParseAddr("100.64.0.3")},
			"critical",
			"The backup server does not answer. I want to look at its screen through the KVM and restart it if it hangs.",
		},
	} {
		if _, err := store.Ask(ctx, r.device, r.level, r.reason); err != nil {
			return nil, fmt.Errorf("making up a request: %w", err)
		}
	}

	return serve.NewHandlers(store, reader, baseURL, apiURL, log)
}

// as makes every caller one fixed peer, on a request that looks as it would
// on the tailnet.
func as(addr string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = addr + ":1"
		r.Host = "tsjit." + tailscaletest.Domain
		r.Header.Del("Origin")
		next.ServeHTTP(w, r)
	})
}

func listenAndServe(ctx context.Context, addr string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}

	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()

	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serving %s: %w", addr, err)
	}

	return nil
}

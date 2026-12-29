// Command tsjit asks a person before a device on the tailnet gets more access,
// and has Tailscale take the access away again.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/peterbourgon/ff/v4"
	"github.com/peterbourgon/ff/v4/ffhelp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/kradalby/tsjit/config"
	"github.com/kradalby/tsjit/serve"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:], os.Stdout, os.Stderr)

	stop()

	if err != nil {
		fmt.Fprintln(os.Stderr, "tsjit:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	root := &ff.Command{
		Name:        "tsjit",
		Usage:       "tsjit <command>",
		ShortHelp:   "just-in-time access for a tailnet",
		Subcommands: []*ff.Command{newServeCmd(stdout)},
	}

	err := root.ParseAndRun(ctx, args)
	if errors.Is(err, ff.ErrHelp) || errors.Is(err, ff.ErrNoExec) {
		fmt.Fprint(stderr, ffhelp.Command(root.GetSelected()))

		return nil
	}

	return err
}

func newServeCmd(stdout io.Writer) *ff.Command {
	flags := ff.NewFlagSet("serve")
	verbose := flags.BoolLong("verbose", "log the internals of tsnet")

	return &ff.Command{
		Name:      "serve",
		Usage:     "tsjit serve",
		ShortHelp: "join the tailnet and serve; TSJIT_* variables hold the settings",
		Flags:     flags,
		Exec: func(ctx context.Context, _ []string) error {
			cfg, err := config.Load()
			if err != nil {
				return err
			}

			log := slog.New(slog.NewTextHandler(stdout, nil))

			return serve.Run(ctx, cfg, prometheus.DefaultRegisterer, log, *verbose)
		},
	}
}

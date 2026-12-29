package policy

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"tailscale.com/ipn/ipnstate"

	"github.com/kradalby/kra/tsauth"

	"github.com/kradalby/tsjit/access"
)

// Tailnet is the local node, as a Reader asks it about callers: *local.Client,
// or a fake in tests.
type Tailnet interface {
	tsauth.Tailnet

	Status(ctx context.Context) (*ipnstate.Status, error)
}

// Caller is a device on the tailnet, and the person who holds it.
type Caller struct {
	Grant

	Device access.Device
	// Person is empty for a tagged device.
	Person access.Person
}

// Reader reads grants from the local node, anew on every call: a right that
// the policy takes away is gone at once.
type Reader struct {
	// Tailnet is what the host check of the API and the page asks too.
	Tailnet

	log *slog.Logger
}

var _ access.Rights = (*Reader)(nil)

// NewReader returns a Reader.
func NewReader(n Tailnet, log *slog.Logger) (*Reader, error) {
	if n == nil || log == nil {
		return nil, fmt.Errorf("%w: incomplete policy.Reader", access.ErrInvalid)
	}

	return &Reader{Tailnet: n, log: log}, nil
}

// Identify returns who calls from an address. Any doubt is ErrNotAllowed.
func (r *Reader) Identify(ctx context.Context, remoteAddr string) (Caller, error) {
	addr, err := parseAddr(remoteAddr)
	if err != nil {
		return Caller{}, fmt.Errorf("%w: caller address: %w", access.ErrNotAllowed, err)
	}

	who, err := r.WhoIs(ctx, remoteAddr)
	if err != nil {
		return Caller{}, fmt.Errorf("%w: caller not identified: %w", access.ErrNotAllowed, err)
	}

	if who == nil || who.Node == nil || who.Node.StableID == "" || who.UserProfile == nil {
		return Caller{}, fmt.Errorf("%w: caller not identified", access.ErrNotAllowed)
	}

	name, _, _ := strings.Cut(who.Node.Name, ".")
	c := Caller{Device: access.Device{ID: who.Node.StableID, Name: name, Addr: addr}}

	c.Grant, err = Parse(who.CapMap)
	if err != nil {
		r.log.ErrorContext(ctx, "grant of a caller", "device", name, "err", err)

		return Caller{}, fmt.Errorf("%w: %w", access.ErrNotAllowed, err)
	}

	if who.Node.IsTagged() {
		c.Approve = nil

		return c, nil
	}

	c.Person = access.Person{
		ID:   who.UserProfile.ID,
		Name: cmp.Or(who.UserProfile.DisplayName, who.UserProfile.LoginName),
		Node: who.Node.StableID,
		Addr: addr,
	}

	return c, nil
}

func parseAddr(s string) (netip.Addr, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), nil
	}

	return netip.ParseAddr(s)
}

// Offer implements access.Rights.
func (r *Reader) Offer(ctx context.Context, d access.Device, l access.Level) (access.Offer, error) {
	c, err := r.Identify(ctx, d.Addr.String())
	if err != nil {
		return access.Offer{}, err
	}

	offer, ok := c.Request[l]
	if c.Device.ID != d.ID || !ok {
		return access.Offer{}, fmt.Errorf("%w: the policy does not offer %s to %s", access.ErrNotAllowed, l, d.Name)
	}

	return offer, nil
}

// MayAnswer implements access.Rights.
func (r *Reader) MayAnswer(ctx context.Context, p access.Person, l access.Level) error {
	c, err := r.Identify(ctx, p.Addr.String())
	if err != nil {
		return err
	}

	if c.Person.ID != p.ID || c.Person.Node != p.Node || !c.MayApprove(l) {
		return fmt.Errorf("%w: the policy does not let %s answer for %s", access.ErrNotAllowed, p.Name, l)
	}

	return nil
}

// Askers returns the devices that may ask for anything, by name. With an error
// it returns those that it could look up.
func (r *Reader) Askers(ctx context.Context) ([]Caller, error) {
	st, err := r.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing devices: %w", err)
	}

	var (
		askers []Caller
		errs   []error
	)

	for _, p := range st.Peer {
		if len(p.TailscaleIPs) == 0 {
			continue
		}

		c, err := r.Identify(ctx, p.TailscaleIPs[0].String())

		switch {
		case errors.Is(err, ErrMalformed):
			// It may ask for nothing. Identify has logged it.
		case err != nil:
			errs = append(errs, err)
		case len(c.Request) > 0:
			askers = append(askers, c)
		}
	}

	slices.SortFunc(askers, func(a, b Caller) int { return strings.Compare(a.Device.Name, b.Device.Name) })

	return askers, errors.Join(errs...)
}

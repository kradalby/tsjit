// Package policy reads what the tailnet policy grants a caller of tsjit.
package policy

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"

	"github.com/kradalby/tsjit/access"
)

// Cap is the capability that holds all of tsjit's configuration.
const Cap peercap.Cap = "kradalby.no/cap/tsjit"

// ErrMalformed means that a grant cannot be understood.
var ErrMalformed = errors.New("malformed capability value")

// Grant is one value of Cap, or all values of a caller together.
type Grant struct {
	// Request holds the levels that the device may ask for.
	Request map[access.Level]access.Offer `json:"request,omitzero"`
	// Approve lists the levels that the person may answer and close.
	Approve []access.Level `json:"approve,omitzero"`
}

// Parse adds up a caller's grants. One value that this build does not fully
// understand refuses the caller everything, because it may be a restriction.
func Parse(caps tailcfg.PeerCapMap) (Grant, error) {
	var sum Grant

	for _, raw := range caps[Cap] {
		// A pointer, because null would leave a struct as it is.
		var g *Grant
		if err := json.Unmarshal([]byte(raw), &g, json.RejectUnknownMembers(true)); err != nil {
			return Grant{}, fmt.Errorf("%w: %w", ErrMalformed, err)
		}

		if g == nil {
			return Grant{}, fmt.Errorf("%w: null", ErrMalformed)
		}

		// The JSON package takes null for a level without checking it.
		if slices.Contains(g.Approve, "") {
			return Grant{}, fmt.Errorf("%w: level null", ErrMalformed)
		}

		for level, offer := range g.Request {
			if err := offer.Check(); err != nil {
				return Grant{}, fmt.Errorf("%w: %s: %w", ErrMalformed, level, err)
			}

			if other, ok := sum.Request[level]; ok && other != offer {
				return Grant{}, fmt.Errorf("%w: two different offers for %s", ErrMalformed, level)
			}

			if sum.Request == nil {
				sum.Request = map[access.Level]access.Offer{}
			}

			sum.Request[level] = offer
		}

		sum.Approve = append(sum.Approve, g.Approve...)
	}

	levels := map[access.Attribute]access.Level{}

	for level, offer := range sum.Request {
		// The approver would open more than the page says.
		if other, ok := levels[offer.Attr]; ok {
			return Grant{}, fmt.Errorf("%w: %s and %s share %s", ErrMalformed, min(level, other), max(level, other), offer.Attr)
		}

		levels[offer.Attr] = level
	}

	return sum, nil
}

// MayApprove reports whether the grant lets a person answer for a level.
func (g Grant) MayApprove(l access.Level) bool { return slices.Contains(g.Approve, l) }

// IsApprover reports whether the grant lets a person answer anything.
func (g Grant) IsApprover() bool { return len(g.Approve) > 0 }

package tailscaletest

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

// Domain is the tailnet of every Tailnet.
const Domain = "example.ts.net"

// Peer is one device on a Tailnet, with what the policy grants it on tsjit. One
// without an address has left.
type Peer struct {
	Addr   string
	ID     tailcfg.StableNodeID
	Name   string
	Tags   []string
	UserID tailcfg.UserID
	User   string
	Caps   tailcfg.PeerCapMap
	// Err, if set, is the answer to who it is.
	Err error
}

// Tailnet answers as the local tailscaled of a node named tsjit does.
type Tailnet struct {
	mu    sync.Mutex
	Peers []Peer
	// Err, if set, is the answer to everything.
	Err error
}

// Update changes the tailnet while it is in use.
func (n *Tailnet) Update(change func(*Tailnet)) {
	n.mu.Lock()
	defer n.mu.Unlock()

	change(n)
}

// WhoIs returns the peer at an address, with or without a port.
func (n *Tailnet) WhoIs(ctx context.Context, addr string) (*apitype.WhoIsResponse, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if err := cmp.Or(ctx.Err(), n.Err); err != nil {
		return nil, err
	}

	host := addr
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		host = ap.Addr().String()
	}

	i := slices.IndexFunc(n.Peers, func(p Peer) bool { return p.Addr == host })
	if i < 0 {
		return nil, errors.New("no match for IP:port")
	}

	p := n.Peers[i]
	if p.Err != nil {
		return nil, p.Err
	}

	who := &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{StableID: p.ID, Name: p.Name + "." + Domain + ".", ComputedName: p.Name, Tags: p.Tags, User: p.UserID},
		UserProfile: &tailcfg.UserProfile{ID: p.UserID, DisplayName: p.User, LoginName: p.User + "@example.com"},
		CapMap:      p.Caps,
	}

	if len(p.Tags) > 0 {
		who.UserProfile = &tailcfg.UserProfile{LoginName: "tagged-devices", DisplayName: "Tagged Devices"}
	}

	return who, nil
}

// StatusWithoutPeers returns the node itself.
func (n *Tailnet) StatusWithoutPeers(ctx context.Context) (*ipnstate.Status, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if err := cmp.Or(ctx.Err(), n.Err); err != nil {
		return nil, err
	}

	return &ipnstate.Status{Self: &ipnstate.PeerStatus{DNSName: "tsjit." + Domain + "."}}, nil
}

// Status returns the node and its peers.
func (n *Tailnet) Status(ctx context.Context) (*ipnstate.Status, error) {
	st, err := n.StatusWithoutPeers(ctx)
	if err != nil {
		return nil, err
	}

	n.mu.Lock()
	defer n.mu.Unlock()

	st.Peer = map[key.NodePublic]*ipnstate.PeerStatus{}

	for _, p := range n.Peers {
		if p.Addr == "" {
			continue
		}

		tags := views.SliceOf(p.Tags)
		st.Peer[key.NewNode().Public()] = &ipnstate.PeerStatus{
			ID: p.ID, HostName: p.Name, DNSName: p.Name + "." + Domain + ".",
			TailscaleIPs: []netip.Addr{netip.MustParseAddr(p.Addr)}, Tags: &tags,
		}
	}

	return st, nil
}

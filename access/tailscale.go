package access

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"tailscale.com/client/tailscale/v2"
	"tailscale.com/tailcfg"
)

// maxComment is the API's limit. It counts bytes, though it says characters.
const maxComment = 200

// loginTimeout is short, because the first login may take two tries, and all
// of it comes off apiTimeout.
const loginTimeout = 10 * time.Second

// Attributes is the part of the Tailscale API that tsjit uses. Set takes the
// end time as an argument, so no caller can leave it out.
type Attributes interface {
	Set(ctx context.Context, d tailcfg.StableNodeID, a Attribute, until time.Time, comment string) error
	// Get returns the attributes of tsjit that are on. A zero time has no end.
	Get(ctx context.Context, d tailcfg.StableNodeID) (map[Attribute]time.Time, error)
	Delete(ctx context.Context, d tailcfg.StableNodeID, a Attribute) error
}

// TailscaleConfig says how to reach the Tailscale API.
type TailscaleConfig struct {
	// ClientID and ClientSecret are of an OAuth client that may only write
	// posture attributes.
	ClientID, ClientSecret string
	// BaseURL is empty for Tailscale itself.
	BaseURL string
	// HTTP takes the place of the OAuth client in tests.
	HTTP *http.Client
}

// Tailscale sets attributes through the Tailscale API.
type Tailscale struct{ devices *tailscale.DevicesResource }

var _ Attributes = (*Tailscale)(nil)

// NewTailscale returns a client of the Tailscale API.
func NewTailscale(cfg TailscaleConfig) (*Tailscale, error) {
	c := &tailscale.Client{HTTP: cfg.HTTP}

	if cfg.HTTP == nil {
		if cfg.ClientID == "" || cfg.ClientSecret == "" {
			return nil, fmt.Errorf("%w: OAuth client without id or secret", ErrInvalid)
		}

		// Another way to log in, such as workload identity, goes here.
		c.Auth = &login{clientcredentials.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Scopes:       []string{"devices:posture_attributes"},
		}}
	}

	if cfg.BaseURL != "" {
		u, err := url.Parse(cfg.BaseURL)
		if err != nil {
			return nil, fmt.Errorf("parsing API URL: %w", err)
		}

		c.BaseURL = u
	}

	return &Tailscale{devices: c.Devices()}, nil
}

// login is tailscale.OAuth with a limit: that one waits for ever, whatever the
// caller's context says. An answer would then never end.
type login struct{ clientcredentials.Config }

// HTTPClient implements tailscale.Auth.
func (l *login) HTTPClient(orig *http.Client, baseURL string) *http.Client {
	l.TokenURL = baseURL + "/api/v2/oauth/token"

	c := l.Client(context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Timeout: loginTimeout}))

	return &http.Client{Transport: impatient{c.Transport}, Timeout: orig.Timeout}
}

// impatient returns when the caller's time is up. oauth2 lets a caller wait for
// the logins of all others first.
type impatient struct{ http.RoundTripper }

// RoundTrip implements http.RoundTripper. A request that is left behind does
// nothing any more: once it has its login, its context is over.
func (t impatient) RoundTrip(r *http.Request) (*http.Response, error) {
	var (
		resp *http.Response
		err  error
	)

	done := make(chan struct{})

	go func() {
		defer close(done)

		resp, err = t.RoundTripper.RoundTrip(r) //nolint:bodyclose // the caller does, or else the end of its context
	}()

	select {
	case <-done:
		return resp, err
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

// Set implements Attributes.
func (t *Tailscale) Set(ctx context.Context, d tailcfg.StableNodeID, a Attribute, until time.Time, comment string) error {
	if !until.After(time.Now()) {
		return fmt.Errorf("%w: attribute %s without an end", ErrInvalid, a)
	}

	if len(comment) > maxComment {
		end := maxComment - len("…")
		for !utf8.RuneStart(comment[end]) {
			end--
		}

		comment = comment[:end] + "…"
	}

	err := t.devices.SetPostureAttribute(ctx, string(d), string(a), tailscale.DevicePostureAttributeRequest{
		Value:   true,
		Expiry:  tailscale.Time{Time: until.UTC()},
		Comment: comment,
	})
	if err != nil {
		return fmt.Errorf("setting %s: %w", a, err)
	}

	return nil
}

// Get implements Attributes.
func (t *Tailscale) Get(ctx context.Context, d tailcfg.StableNodeID) (map[Attribute]time.Time, error) {
	res, err := t.devices.GetPostureAttributes(ctx, string(d))
	if tailscale.IsNotFound(err) {
		// The device left the tailnet, and took its attributes along.
		return map[Attribute]time.Time{}, nil
	}

	if err != nil {
		return nil, fmt.Errorf("reading attributes: %w", err)
	}

	on := map[Attribute]time.Time{}

	for key, value := range res.Attributes {
		var a Attribute

		// Tailscale needs a moment to remove one that has ended.
		until := res.Expiries[key].Time
		if a.UnmarshalText([]byte(key)) == nil && value == true && (until.IsZero() || time.Now().Before(until)) {
			on[a] = until
		}
	}

	return on, nil
}

// Delete implements Attributes.
func (t *Tailscale) Delete(ctx context.Context, d tailcfg.StableNodeID, a Attribute) error {
	if err := t.devices.DeletePostureAttribute(ctx, string(d), string(a)); err != nil {
		return fmt.Errorf("deleting %s: %w", a, err)
	}

	return nil
}

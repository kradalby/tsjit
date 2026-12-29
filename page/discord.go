package page

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/kradalby/tsjit/access"
)

// Discord sends requests to a webhook.
type Discord struct{ webhook, baseURL string }

var _ access.Notifier = (*Discord)(nil)

// NewDiscord returns a notifier. The webhook's address is a secret.
func NewDiscord(webhook, baseURL string) (*Discord, error) {
	u, err := url.Parse(webhook)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("%w: Discord webhook is not a web address", access.ErrInvalid)
	}

	return &Discord{webhook: webhook, baseURL: baseURL}, nil
}

// Notify implements access.Notifier. It leaves the reason out: an agent wrote
// it, and Discord is not the place for it.
func (d *Discord) Notify(ctx context.Context, r access.Request) error {
	body, err := json.Marshal(map[string]any{
		"content":          fmt.Sprintf("%s asks for %s. %s/r/%s", r.Device.Name, r.Level, d.baseURL, r.ID),
		"allowed_mentions": map[string]any{"parse": []string{}},
	})
	if err != nil {
		return fmt.Errorf("encoding message: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.webhook, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: Discord webhook", access.ErrInvalid)
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// A url.Error names the address.
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}

		return fmt.Errorf("calling Discord: %w", err)
	}
	defer resp.Body.Close()

	// The connection is reused only after the body is read.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))

	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%w: Discord answered %s", access.ErrInvalid, resp.Status)
	}

	return nil
}

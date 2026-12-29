package page

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/chasefleming/elem-go"
	"golang.org/x/sync/errgroup"

	"github.com/kradalby/tsjit/policy"
)

// refresh is how often a stream looks for what only time or the policy
// changes. It also finds connections that are gone.
const refresh = 15 * time.Second

// digest names a piece of a page, so that a stream can tell if it is old.
func digest(html string) string {
	sum := sha256.Sum256([]byte(html))

	return hex.EncodeToString(sum[:8])
}

// message is one server-sent event. A line break of any kind ends a field, so
// none may come through from what an agent wrote.
func message(html string) string {
	html = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(html)

	return "id: " + digest(html) + "\ndata: " + strings.ReplaceAll(html, "\n", "\ndata: ") + "\n\n"
}

// show returns a part of a page, or false if the caller may not see it.
type show func(context.Context, policy.Caller) (elem.Node, bool)

var errEnded = errors.New("the stream ended")

// stream sends what each show returns whenever it differs from what the browser
// has. One that takes long does not hold up the others. It ends when one of them
// says so or the caller's rights are gone.
func (s *server) stream(w http.ResponseWriter, r *http.Request, shows ...show) {
	w.Header().Set("Content-Type", "text/event-stream")

	seen := r.URL.Query()["seen"]
	if last := r.Header.Get("Last-Event-ID"); last != "" {
		seen = []string{last}
	}

	out := &events{w: w}
	g, ctx := errgroup.WithContext(r.Context())

	for _, show := range shows {
		g.Go(func() error {
			s.follow(ctx, out, r.RemoteAddr, seen, show)

			return errEnded
		})
	}

	_ = g.Wait()
}

// events lets several parts of a page write to one stream.
type events struct {
	mu sync.Mutex
	w  http.ResponseWriter
}

func (e *events) send(out string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	// A stream outlives the server's deadline for an answer, but not a browser
	// that stops reading. The next event comes before this deadline.
	c := http.NewResponseController(e.w)
	_ = c.SetWriteDeadline(time.Now().Add(2 * refresh))

	if _, err := e.w.Write([]byte(out)); err != nil {
		return err
	}

	return c.Flush()
}

func (s *server) follow(ctx context.Context, w *events, remoteAddr string, seen []string, show show) {
	tick := time.NewTicker(refresh)
	defer tick.Stop()

	for {
		changed := s.Store.Changed()

		caller, err := s.Policy.Identify(ctx, remoteAddr)
		if err != nil || !caller.IsApprover() {
			return
		}

		node, ok := show(ctx, caller)
		if !ok || ctx.Err() != nil {
			return
		}

		html, out := node.Render(), ":\n\n"
		if !slices.Contains(seen, digest(html)) {
			out = message(html)
		}

		seen = []string{digest(html)}

		if err := w.send(out); err != nil {
			return
		}

		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-tick.C:
		}
	}
}

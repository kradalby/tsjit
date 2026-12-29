package page

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"github.com/chasefleming/elem-go"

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

// stream sends what show returns whenever it differs from what the browser
// has. It ends when show says so or the caller's rights are gone.
func (s *server) stream(w http.ResponseWriter, r *http.Request, show func(policy.Caller) (elem.Node, bool)) {
	c := http.NewResponseController(w)
	// A stream outlives the server's deadline for an answer.
	_ = c.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")

	seen := cmp.Or(r.Header.Get("Last-Event-ID"), r.URL.Query().Get("seen"))

	tick := time.NewTicker(refresh)
	defer tick.Stop()

	for {
		changed := s.Store.Changed()

		caller, err := s.Policy.Identify(r.Context(), r.RemoteAddr)
		if err != nil || !caller.IsApprover() {
			return
		}

		node, ok := show(caller)
		if !ok {
			return
		}

		out := ":\n\n"
		if html := node.Render(); digest(html) != seen {
			seen, out = digest(html), message(html)
		}

		if _, err := w.Write([]byte(out)); err != nil {
			return
		}

		if err := c.Flush(); err != nil {
			return
		}

		select {
		case <-r.Context().Done():
			return
		case <-changed:
		case <-tick.C:
		}
	}
}

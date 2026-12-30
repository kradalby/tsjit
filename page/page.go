// Package page serves tsjit to people: what waits for them, one request with
// its buttons, and what is open now. It also tells them on Discord.
package page

import (
	"cmp"
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/chasefleming/elem-go"

	"github.com/kradalby/kra/assets"
	"github.com/kradalby/kra/htmxjs"
	"github.com/kradalby/kra/htmxsse"
	"github.com/kradalby/kra/tsauth"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/policy"
)

const (
	maxForm     = 4 << 10
	openTimeout = 10 * time.Second
	// reread is how long an open list goes without asking Tailscale, if nobody
	// answers anything. Then it finds what happened outside of tsjit.
	reread       = 5 * time.Minute
	staticPrefix = "/static/"
)

//go:embed static
var staticFiles embed.FS

// Config is what the page needs. All of it is required.
type Config struct {
	Store  *access.Store
	Policy *policy.Reader
	Log    *slog.Logger
}

type server struct {
	Config

	static *assets.Set
}

// New returns the handler for the people's port.
func New(cfg Config) (http.Handler, error) {
	if cfg.Store == nil || cfg.Policy == nil || cfg.Log == nil {
		return nil, fmt.Errorf("%w: incomplete page.Config", access.ErrInvalid)
	}

	static, err := assets.New(staticFiles, assets.Config{Prefix: staticPrefix, Roots: []string{"static"}})
	if err != nil {
		return nil, fmt.Errorf("loading static files: %w", err)
	}

	s := &server{Config: cfg, static: static}
	mux := http.NewServeMux()
	mux.Handle("GET "+staticPrefix, static.Handler())
	mux.Handle("GET "+htmxjs.Prefix, htmxjs.Handler())
	mux.HandleFunc("GET /{$}", s.approver(s.index))
	mux.Handle("GET "+htmxsse.Prefix, htmxsse.Handler())
	mux.HandleFunc("GET /events", s.approver(s.indexEvents))
	mux.HandleFunc("GET /r/{id}", s.approver(s.request))
	mux.HandleFunc("GET /r/{id}/events", s.approver(s.requestEvents))
	mux.HandleFunc("POST /r/{id}", s.approver(s.answer))
	mux.HandleFunc("POST /close", s.approver(s.close))
	mux.HandleFunc("/", s.approver(func(w http.ResponseWriter, r *http.Request, c policy.Caller) {
		s.problem(w, r, c, http.StatusNotFound, "There is no such page.")
	}))

	h, err := tsauth.Require(tsauth.Config{
		Cap:     policy.Cap,
		Tailnet: cfg.Policy,
		// Any grant gets through to approver, which reads it strictly.
		Allow: func(tsauth.Cap) bool { return true },
		Deny:  func(w http.ResponseWriter, r *http.Request, _ tsauth.Denial) { s.refuse(w, r) },
		Log:   cfg.Log,
	}, mux)
	if err != nil {
		return nil, fmt.Errorf("guarding the page: %w", err)
	}

	return secure(h), nil
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; "+
			"form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

type handler func(w http.ResponseWriter, r *http.Request, c policy.Caller)

// approver lets in people who may answer something. It asks on every request,
// so a right that is gone counts at the tap.
func (s *server) approver(next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := s.Policy.Identify(r.Context(), r.RemoteAddr)
		if err != nil || !c.IsApprover() {
			s.Log.WarnContext(r.Context(), "page: refused", "remote", r.RemoteAddr, "device", c.Device.Name, "err", err)
			s.refuse(w, r)

			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		next(w, r, c)
	}
}

func (s *server) refuse(w http.ResponseWriter, r *http.Request) {
	s.problem(w, r, policy.Caller{}, http.StatusForbidden, "You cannot answer this from this device.")
}

func (s *server) index(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	s.showIndex(w, r, c, http.StatusOK, "")
}

func (s *server) showIndex(w http.ResponseWriter, r *http.Request, c policy.Caller, status int, notice string) {
	open := openNode(s.open(r.Context(), c, &reading{}))

	s.write(w, r, status, "tsjit", c, noticeNode(notice),
		liveNode("/events", waitingNode(s.waitingFor(c)), open))
}

func (s *server) waitingFor(c policy.Caller) []access.Request {
	return slices.DeleteFunc(s.Store.Waiting(), func(r access.Request) bool { return !c.MayApprove(r.Level) })
}

func (s *server) indexEvents(w http.ResponseWriter, r *http.Request, _ policy.Caller) {
	var last reading

	s.stream(w, r,
		func(_ context.Context, c policy.Caller) (elem.Node, bool) { return waitingNode(s.waitingFor(c)), true },
		func(ctx context.Context, c policy.Caller) (elem.Node, bool) {
			return openNode(s.open(ctx, c, &last)), true
		},
	)
}

// reading is what Tailscale said for one page.
type reading struct {
	at      time.Time
	changed <-chan struct{}
	on      map[tailcfg.StableNodeID]map[access.Attribute]time.Time
}

func (r *reading) isOld() bool {
	select {
	case <-r.changed:
		return true
	default:
		return time.Since(r.at) >= reread
	}
}

// closable lists what the caller may close, if it is open. An attribute has the
// level that the policy gives it now. One that the policy no longer offers keeps
// the level that it was opened for, which a restart forgets. With an error the
// list may be too short.
func (s *server) closable(ctx context.Context, c policy.Caller) ([]access.Access, error) {
	askers, err := s.Policy.Askers(ctx)

	type key struct {
		device tailcfg.StableNodeID
		attr   access.Attribute
	}

	var (
		closable []access.Access
		offered  = map[key]bool{}
	)

	for _, a := range askers {
		for level, offer := range a.Request {
			offered[key{a.Device.ID, offer.Attr}] = true

			if c.MayApprove(level) {
				closable = append(closable, access.Access{Device: a.Device, Level: level, Offer: offer})
			}
		}
	}

	for _, a := range s.Store.Tried() {
		if !offered[key{a.Device.ID, a.Offer.Attr}] && c.MayApprove(a.Level) {
			closable = append(closable, a)
		}
	}

	return closable, err
}

// open lists what the caller may close now, and whether something is missing. It
// asks Tailscale, so the list is right after a restart too.
func (s *server) open(ctx context.Context, c policy.Caller, last *reading) ([]access.Access, bool) {
	// For all devices together.
	ctx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()

	if last.isOld() {
		*last = reading{
			at: time.Now(), changed: s.Store.Changed(), on: map[tailcfg.StableNodeID]map[access.Attribute]time.Time{},
		}
	}

	closable, failed := s.closable(ctx, c)

	var open []access.Access

	for _, o := range closable {
		on, ok := last.on[o.Device.ID]
		if !ok {
			err := ctx.Err()
			if err == nil {
				on, err = s.Store.Open(ctx, o.Device)
			}

			if err != nil {
				failed = errors.Join(failed, fmt.Errorf("%s: %w", o.Device.Name, err))
			}

			last.on[o.Device.ID] = on
		}

		if until, ok := on[o.Offer.Attr]; ok && (until.IsZero() || time.Now().Before(until)) {
			o.Until = until
			open = append(open, o)
		}
	}

	slices.SortFunc(open, func(a, b access.Access) int {
		return cmp.Or(strings.Compare(a.Device.Name, b.Device.Name), cmp.Compare(a.Level, b.Level),
			cmp.Compare(a.Device.ID, b.Device.ID), cmp.Compare(a.Offer.Attr, b.Offer.Attr))
	})

	// Without an answer, the next look asks again.
	maps.DeleteFunc(last.on, func(_ tailcfg.StableNodeID, on map[access.Attribute]time.Time) bool { return on == nil })

	if failed != nil && !errors.Is(ctx.Err(), context.Canceled) {
		s.Log.ErrorContext(ctx, "page: listing open access", "err", failed)
	}

	return open, failed != nil
}

// find returns the request in the path if the caller may answer it, or
// writes why not.
func (s *server) find(w http.ResponseWriter, r *http.Request, c policy.Caller) (access.Request, error) {
	req, err := s.Store.Get(access.RequestID(r.PathValue("id")))

	switch {
	case err != nil:
		s.problem(w, r, c, http.StatusNotFound,
			"This request is gone. tsjit forgets requests when it restarts, and the agent can ask again.")
	case !c.MayApprove(req.Level):
		err = access.ErrNotAllowed
		s.refuse(w, r)
	}

	return req, err
}

func (s *server) request(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	if req, err := s.find(w, r, c); err == nil {
		s.showRequest(w, r, c, req, http.StatusOK, "")
	}
}

func (s *server) requestEvents(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	req, err := s.find(w, r, c)
	if err != nil {
		return
	}

	s.stream(w, r, func(_ context.Context, c policy.Caller) (elem.Node, bool) {
		req, err := s.Store.Get(req.ID)

		return requestNode(req, c), err == nil && c.MayApprove(req.Level)
	})
}

func (s *server) showRequest(w http.ResponseWriter, r *http.Request, c policy.Caller, req access.Request, status int, notice string) {
	s.write(w, r, status, string(req.Level)+" on "+req.Device.Name, c, noticeNode(notice),
		liveNode("/r/"+string(req.ID)+"/events", requestNode(req, c)))
}

// decision reads the button that was tapped.
func decision(r *http.Request) (access.Decision, error) {
	if err := r.ParseForm(); err != nil {
		return nil, fmt.Errorf("%w: form: %w", access.ErrInvalid, err)
	}

	answer, wait := r.PostForm["answer"], r.PostForm["for"]

	switch {
	case len(answer) == 1 && answer[0] == "deny" && len(wait) == 0:
		return access.Deny{}, nil
	case len(answer) == 0 && len(wait) == 1:
		var d access.Duration
		if err := d.UnmarshalText([]byte(wait[0])); err != nil {
			return nil, err
		}

		return access.Approve{For: d, Offer: r.PostForm.Get("offer")}, nil
	default:
		return nil, fmt.Errorf("%w: neither a time nor a denial", access.ErrInvalid)
	}
}

// failed logs a tap that did not do what the button said.
func (s *server) failed(r *http.Request, c policy.Caller, d access.Device, l access.Level, err error) {
	s.Log.WarnContext(r.Context(), "page: tap failed", "path", r.URL.Path,
		"device", d.Name, "level", l, "person", c.Person.Name, "err", err)
}

func (s *server) answer(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	req, err := s.find(w, r, c)
	if err != nil {
		s.failed(r, c, req.Device, req.Level, err)

		return
	}

	answer, err := decision(r)
	if err == nil {
		req, err = s.Store.Decide(r.Context(), req.ID, c.Person, answer)
	}

	if err == nil {
		http.Redirect(w, r, "/r/"+string(req.ID), http.StatusSeeOther)

		return
	}

	s.failed(r, c, req.Device, req.Level, err)

	status, notice := explain(err)
	s.showRequest(w, r, c, req, status, notice)
}

func explain(err error) (int, string) {
	if failed, ok := errors.AsType[*access.OpenError](err); ok {
		if failed.MayBeOpen {
			return http.StatusBadGateway, "Something went wrong, and the access may be open. " +
				"If the list of what is open has it, close it there. If not, look at the device in the Tailscale admin console. The error: " + failed.Err.Error()
		}

		return http.StatusBadGateway, "This approval failed and left nothing open. Tailscale said: " + failed.Err.Error()
	}

	switch {
	case errors.Is(err, access.ErrAnswered):
		return http.StatusConflict, "This request no longer takes an answer. Nothing changed."
	case errors.Is(err, access.ErrChanged):
		return http.StatusConflict, "The policy has changed this offer. Nothing was opened. Read it again before you answer."
	case errors.Is(err, access.ErrNotAllowed):
		return http.StatusConflict, "The policy no longer allows this. Nothing changed."
	case errors.Is(err, access.ErrInvalid):
		return http.StatusBadRequest, "That is not one of the buttons. Nothing changed."
	default:
		return http.StatusBadGateway, "Something went wrong. Nothing changed."
	}
}

func (s *server) close(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	closable, err := s.closable(r.Context(), c)
	device, attr := r.PostFormValue("device"), r.PostFormValue("attr")

	i := slices.IndexFunc(closable, func(o access.Access) bool {
		return string(o.Device.ID) == device && string(o.Offer.Attr) == attr
	})
	if i < 0 {
		s.failed(r, c, access.Device{Name: device}, "", cmp.Or(err, fmt.Errorf("%w: %s", access.ErrNotAllowed, attr)))

		if err != nil {
			s.showIndex(w, r, c, http.StatusBadGateway, "tsjit cannot read the list of devices now, so it closed nothing.")
		} else {
			s.problem(w, r, c, http.StatusNotFound, "tsjit knows no such access that you may close. If it is still open, "+
				"it ends by itself, or you can remove the attribute in the Tailscale admin console.")
		}

		return
	}

	o := closable[i]
	if err := s.Store.Close(r.Context(), o.Device, o.Level, o.Offer.Attr, c.Person); err != nil {
		s.failed(r, c, o.Device, o.Level, err)

		// Refused before Tailscale was asked, so nothing says that it is open.
		if errors.Is(err, access.ErrNotAllowed) {
			status, notice := explain(err)
			s.problem(w, r, c, status, notice)

			return
		}

		notice := "This is still open."
		if errors.Is(err, access.ErrUnclear) {
			notice = "tsjit cannot tell if this is closed. Look again in a minute."
		}

		s.showIndex(w, r, c, http.StatusBadGateway, notice+" The error: "+err.Error())

		return
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *server) problem(w http.ResponseWriter, r *http.Request, c policy.Caller, status int, text string) {
	s.write(w, r, status, "tsjit", c, noticeNode(text))
}

func (s *server) write(w http.ResponseWriter, r *http.Request, status int, title string, c policy.Caller, body ...elem.Node) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)

	if _, err := w.Write([]byte(documentNode(title, s.static.URL("tsjit.css"), c, body...).Render())); err != nil {
		s.Log.DebugContext(r.Context(), "page: writing", "err", err)
	}
}

// Package page serves tsjit to people: what waits for them, one request with
// its buttons, and what is open now. It also tells them on Discord.
package page

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/chasefleming/elem-go"

	"github.com/kradalby/kra/assets"
	"github.com/kradalby/kra/htmx"
	"github.com/kradalby/kra/htmxjs"
	"github.com/kradalby/kra/tsauth"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/policy"
)

const (
	maxForm      = 4 << 10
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
	mux.HandleFunc("GET /waiting", s.approver(s.waiting))
	mux.HandleFunc("GET /r/{id}", s.approver(s.request))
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
	open, err := s.open(r.Context(), c)
	if err != nil {
		s.Log.ErrorContext(r.Context(), "page: listing open access", "err", err)
	}

	s.write(w, r, status, "tsjit", c, noticeNode(notice), waitingNode(s.waitingFor(c)), openNode(open, err != nil))
}

func (s *server) waitingFor(c policy.Caller) []access.Request {
	return slices.DeleteFunc(s.Store.Waiting(), func(r access.Request) bool { return !c.MayApprove(r.Level) })
}

func (s *server) waiting(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	requests := s.waitingFor(c)
	if r.FormValue("seen") == seen(requests) {
		w.WriteHeader(http.StatusNoContent)

		return
	}

	s.fragment(w, r, waitingNode(requests))
}

// seen names the requests on a page, so that a poll can tell if it is old.
func seen(requests []access.Request) string {
	ids := make([]string, 0, len(requests))
	for _, r := range requests {
		ids = append(ids, string(r.ID))
	}

	return strings.Join(ids, ".")
}

// openAccess is one level that is open on a device.
type openAccess struct {
	Device access.Device
	Level  access.Level
	Offer  access.Offer
	Until  time.Time
}

// open lists what the caller may close. It asks Tailscale, so the list is
// right after a restart too. An error still comes with what was found.
func (s *server) open(ctx context.Context, c policy.Caller) ([]openAccess, error) {
	askers, err := s.Policy.Askers(ctx)
	if err != nil {
		return nil, err
	}

	var (
		open []openAccess
		errs []error
	)

	for _, a := range askers {
		on, err := s.Store.Open(ctx, a.Device)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Device.Name, err))

			continue
		}

		for level, offer := range a.Request {
			if until, ok := on[offer.Attr]; ok && c.MayApprove(level) {
				open = append(open, openAccess{Device: a.Device, Level: level, Offer: offer, Until: until})
			}
		}
	}

	slices.SortFunc(open, func(a, b openAccess) int {
		return strings.Compare(a.Device.Name+" "+string(a.Level), b.Device.Name+" "+string(b.Level))
	})

	return open, errors.Join(errs...)
}

// find returns the request in the path if the caller may answer it, or
// writes why not.
func (s *server) find(w http.ResponseWriter, r *http.Request, c policy.Caller) (access.Request, bool) {
	var id access.RequestID

	err := id.UnmarshalText([]byte(r.PathValue("id")))
	if err != nil {
		err = access.ErrUnknown
	}

	var req access.Request
	if err == nil {
		req, err = s.Store.Get(id)
	}

	switch {
	case err != nil:
		s.problem(w, r, c, http.StatusNotFound,
			"This request is gone. tsjit forgets requests when it restarts, and the agent can ask again.")
	case !c.MayApprove(req.Level):
		s.refuse(w, r)
	default:
		return req, true
	}

	return access.Request{}, false
}

func (s *server) request(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	req, ok := s.find(w, r, c)
	if !ok {
		return
	}

	if !htmx.IsPartial(r) {
		s.showRequest(w, r, c, req, http.StatusOK, "")

		return
	}

	if r.FormValue("seen") == string(req.State) {
		w.WriteHeader(http.StatusNoContent)

		return
	}

	s.fragment(w, r, requestNode(req, c))
}

func (s *server) showRequest(w http.ResponseWriter, r *http.Request, c policy.Caller, req access.Request, status int, notice string) {
	s.write(w, r, status, string(req.Level)+" on "+req.Device.Name, c, noticeNode(notice), requestNode(req, c))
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

		return access.Approve{For: d}, nil
	default:
		return nil, fmt.Errorf("%w: neither a time nor a denial", access.ErrInvalid)
	}
}

func (s *server) answer(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	req, ok := s.find(w, r, c)
	if !ok {
		return
	}

	answer, err := decision(r)
	if err != nil {
		s.showRequest(w, r, c, req, http.StatusBadRequest, "That answer is not one of the buttons. Nothing changed.")

		return
	}

	now, err := s.Store.Decide(r.Context(), req.ID, c.Person, answer)
	if err == nil {
		http.Redirect(w, r, "/r/"+string(req.ID), http.StatusSeeOther)

		return
	}

	status, notice := explain(err)
	s.showRequest(w, r, c, now, status, notice)
}

func explain(err error) (int, string) {
	if failed, ok := errors.AsType[*access.OpenError](err); ok {
		if failed.MayBeOpen {
			return http.StatusBadGateway, "Something went wrong, and the access may be open. " +
				"Look at the device in the Tailscale admin console and remove the attribute there. The error: " + failed.Err.Error()
		}

		return http.StatusBadGateway, "Nothing was opened. Tailscale said: " + failed.Err.Error()
	}

	switch {
	case errors.Is(err, access.ErrAnswered):
		return http.StatusConflict, "This request no longer takes an answer. Nothing changed."
	case errors.Is(err, access.ErrNotAllowed):
		return http.StatusConflict, "The policy no longer allows this. Nothing changed."
	case errors.Is(err, access.ErrInvalid):
		return http.StatusBadRequest, "That time is not one of the buttons. Nothing changed."
	default:
		return http.StatusBadGateway, "Something went wrong. Nothing changed."
	}
}

func (s *server) close(w http.ResponseWriter, r *http.Request, c policy.Caller) {
	var level access.Level

	device := tailcfg.StableNodeID(r.PostFormValue("device"))
	if err := level.UnmarshalText([]byte(r.PostFormValue("level"))); err != nil {
		s.problem(w, r, c, http.StatusBadRequest, "There is no such level.")

		return
	}

	if !c.MayApprove(level) {
		s.refuse(w, r)

		return
	}

	askers, err := s.Policy.Askers(r.Context())
	i := slices.IndexFunc(askers, func(a policy.Caller) bool { return a.Device.ID == device })

	switch {
	case err != nil:
		s.showIndex(w, r, c, http.StatusBadGateway, "The list of devices is not available, so this is still open.")

		return
	case i < 0:
		s.problem(w, r, c, http.StatusNotFound, "This device cannot ask for anything now.")

		return
	}

	if err := s.Store.Close(r.Context(), askers[i].Device, level, c.Person); err != nil {
		s.showIndex(w, r, c, http.StatusBadGateway, "This is still open. The error: "+err.Error())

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

func (s *server) fragment(w http.ResponseWriter, r *http.Request, n elem.Node) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	if _, err := w.Write([]byte(n.Render())); err != nil {
		s.Log.DebugContext(r.Context(), "page: writing", "err", err)
	}
}

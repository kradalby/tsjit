package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"tailscale.com/tailcfg"
)

var (
	// ErrNotAllowed means that the policy does not give the caller this.
	ErrNotAllowed = errors.New("not allowed")
	// ErrUnknown means that there is no such request, for example after a
	// restart.
	ErrUnknown = errors.New("unknown request")
	// ErrDenied means that someone denied the same a short time ago.
	ErrDenied = errors.New("denied")
	// ErrTooMany means that the device has too many calls that wait.
	ErrTooMany = errors.New("too many calls waiting")
	// ErrAnswered means that the request no longer takes an answer.
	ErrAnswered = errors.New("already answered")
	// ErrChanged means that the offer is another one than the person saw.
	ErrChanged = errors.New("the offer has changed")
	// ErrUnclear means that Tailscale does not say if the access is open.
	ErrUnclear = errors.New("not known if it is open")
)

const (
	waitFor     = 12 * time.Hour
	denyFor     = time.Hour
	rememberFor = 24 * time.Hour
	// maxWaits is per device, for all agents on it.
	maxWaits = 16
	// apiTimeout covers to set and read back. To remove gets it again, and so
	// does to read what became of that.
	apiTimeout    = 30 * time.Second
	notifyTimeout = 5 * time.Second
)

// Request is one ask for access and what became of it.
type Request struct {
	ID     RequestID
	Device Device
	Level  Level
	Offer  Offer
	Reason Reason
	State  State
	// Until is the end of this state, or for a state without one, when it
	// began.
	Until time.Time
	// AnsweredBy is who approved or denied.
	AnsweredBy Person
}

// OpenError says that an approval opened nothing, or that this is not certain.
type OpenError struct {
	Err error
	// MayBeOpen means that tsjit could not confirm that nothing is open.
	MayBeOpen bool
}

func (e *OpenError) Error() string { return "opening access: " + e.Err.Error() }

func (e *OpenError) Unwrap() error { return e.Err }

// Rights says what the policy allows right now.
type Rights interface {
	// Offer returns what a device may ask for.
	Offer(ctx context.Context, d Device, l Level) (Offer, error)
	// MayAnswer returns ErrNotAllowed unless the person may answer and close.
	MayAnswer(ctx context.Context, p Person, l Level) error
}

// Notifier tells the approvers about a request.
type Notifier interface {
	Notify(ctx context.Context, r Request) error
}

// Config is what a Store needs. All of it is required.
type Config struct {
	Attributes Attributes
	Rights     Rights
	Notifier   Notifier
	Registerer prometheus.Registerer
	Log        *slog.Logger
}

// Store holds the requests, in memory only. What is open lives in Tailscale.
type Store struct {
	cfg     Config
	metrics metrics

	// answering lets one answer at a time reach Tailscale, so the first one
	// is finished before the next one is judged. Taken before mu. A channel,
	// because synctest cannot pass time while something waits for a mutex.
	answering chan struct{}

	mu       sync.Mutex
	requests map[RequestID]*entry
	// tried is what the last approval for each attribute would open, also if it
	// failed. It has no end if it may be open with another one.
	tried   map[place]Access
	waits   map[tailcfg.StableNodeID]int
	changed chan struct{}
}

// place is where an attribute can be on.
type place struct {
	device tailcfg.StableNodeID
	attr   Attribute
}

type entry struct {
	Request

	// busy means that somebody answers it now. It does not run out meanwhile.
	busy bool
}

// over reports whether the time of its state is up.
func (e *entry) over() bool { return !e.busy && !time.Now().Before(e.Until) }

type metrics struct {
	requests, notifyErrors, tailscaleErrors prometheus.Counter
	answers                                 *prometheus.CounterVec
}

// New returns an empty Store.
func New(cfg Config) (*Store, error) {
	if cfg.Attributes == nil || cfg.Rights == nil || cfg.Notifier == nil || cfg.Registerer == nil || cfg.Log == nil {
		return nil, fmt.Errorf("%w: incomplete access.Config", ErrInvalid)
	}

	counter := func(name, help string) prometheus.Counter {
		return prometheus.NewCounter(prometheus.CounterOpts{Namespace: "tsjit", Name: name, Help: help})
	}
	s := &Store{
		cfg:       cfg,
		answering: make(chan struct{}, 1),
		requests:  map[RequestID]*entry{},
		tried:     map[place]Access{},
		waits:     map[tailcfg.StableNodeID]int{},
		changed:   make(chan struct{}),
		metrics: metrics{
			requests:        counter("requests_total", "Requests that people were asked to answer."),
			notifyErrors:    counter("notify_errors_total", "Requests that no notification was sent for."),
			tailscaleErrors: counter("tailscale_errors_total", "Failures to open, close or read access in Tailscale."),
			answers: prometheus.NewCounterVec(prometheus.CounterOpts{
				Namespace: "tsjit", Name: "answers_total", Help: "Answers from people that took effect.",
			}, []string{"answer"}),
		},
	}

	for _, answer := range []string{"approve", "deny", "close"} {
		s.metrics.answers.WithLabelValues(answer)
	}

	for _, c := range []prometheus.Collector{
		s.metrics.requests, s.metrics.notifyErrors, s.metrics.tailscaleErrors, s.metrics.answers,
	} {
		if err := cfg.Registerer.Register(c); err != nil {
			return nil, fmt.Errorf("registering metrics: %w", err)
		}
	}

	return s, nil
}

// Changed returns a channel that closes when a request comes or changes. Take
// it before you read what you show. Time moves requests on without it.
func (s *Store) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.changed
}

// change wakes everybody who listens. The caller holds mu.
func (s *Store) change() {
	close(s.changed)
	s.changed = make(chan struct{})
}

// view is the request as it stands now: time moves some states on by itself.
func (e *entry) view() Request {
	r := e.Request
	if e.over() {
		switch r.State {
		case StateWaiting:
			r.State = StateExpired
		case StateOpen:
			r.State = StateEnded
		case StateDenied, StateExpired, StateEnded:
		}
	}

	return r
}

// find returns the request of a device for a level that waits or was denied, if
// there is one. The caller holds mu.
func (s *Store) find(d tailcfg.StableNodeID, l Level) *entry {
	for _, e := range s.requests {
		if e.Device.ID != d || e.Level != l {
			continue
		}

		if r := e.view(); r.State == StateWaiting || r.State == StateDenied && !e.over() {
			return e
		}
	}

	return nil
}

// opened returns the request that opened an attribute, if it is still open as
// far as the store knows. The caller holds mu.
func (s *Store) opened(d tailcfg.StableNodeID, a Attribute) *entry {
	for _, e := range s.requests {
		if e.Device.ID == d && e.Offer.Attr == a && e.view().State == StateOpen {
			return e
		}
	}

	return nil
}

// Ask asks for a level. There is one live request per device and level: a
// second ask returns the first one. With ErrDenied comes the denied request.
func (s *Store) Ask(ctx context.Context, d Device, l Level, reason Reason) (Request, error) {
	offer, err := s.cfg.Rights.Offer(ctx, d, l)
	if err != nil {
		return Request{}, err
	}

	r, before, err := s.pending(d, l, offer.Attr)
	if r.ID != "" {
		return r, err
	}

	open, err := s.Open(ctx, d)
	if err != nil {
		return Request{}, err
	}

	until, isOpen := open[offer.Attr]

	r, fresh, err := s.add(d, l, offer, reason, until, isOpen, before)
	if !fresh {
		return r, err
	}

	s.metrics.requests.Inc()
	s.cfg.Log.InfoContext(ctx, "access requested", "request", r.ID, "device", d.Name, "level", l)

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), notifyTimeout)
	defer cancel()

	if err := s.cfg.Notifier.Notify(ctx, r); err != nil {
		s.metrics.notifyErrors.Inc()
		s.cfg.Log.ErrorContext(ctx, "notifying approvers", "request", r.ID, "err", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Somebody may have answered while Discord was slow.
	return s.requests[r.ID].answer()
}

// pending answers an ask from memory, if a request waits or was denied. If not,
// it returns what opened the attribute: Tailscale knows better if that is still
// open.
func (s *Store) pending(d Device, l Level, a Attribute) (Request, *entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if e := s.find(d.ID, l); e != nil {
		if e.Device != d {
			// An approval asks the policy about this address.
			e.Device = d
			s.change()
		}

		r, err := e.answer()

		return r, nil, err
	}

	return Request{}, s.opened(d.ID, a), nil
}

// answer is what an ask gets for this request.
func (e *entry) answer() (Request, error) {
	r := e.view()
	if r.State == StateDenied {
		return r, ErrDenied
	}

	return r, nil
}

// add makes a request, unless the level is open or another call was faster.
// What was open before Tailscale was read, and is not open there, is over.
func (s *Store) add(
	d Device, l Level, offer Offer, reason Reason, until time.Time, isOpen bool, before *entry,
) (Request, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if e := s.find(d.ID, l); e != nil {
		r, err := e.answer()

		return r, false, err
	}

	e := s.opened(d.ID, offer.Attr)
	if e != nil && e != before {
		until, isOpen = e.Until, true
	} else if before != nil && before.State != StateOpen {
		// Closed since Tailscale was read.
		isOpen = false
	}

	switch {
	case isOpen && e != nil && e.Level == l:
		// Somebody may have changed the end elsewhere.
		if !until.IsZero() && !until.Equal(e.Until) {
			e.Until = until
			s.change()
		}

		r := e.view()
		r.Until = until

		return r, false, nil
	case isOpen:
		return Request{Device: d, Level: l, Offer: offer, State: StateOpen, Until: until}, false, nil
	default:
		s.end(d.ID, offer.Attr)
	}

	for id, old := range s.requests {
		if time.Since(old.Until) > rememberFor {
			delete(s.requests, id)
		}
	}

	e = &entry{
		ID: newRequestID(), Device: d, Level: l, Offer: offer, Reason: reason,
		State: StateWaiting, Until: time.Now().Add(waitFor),
	}
	s.requests[e.ID] = e
	s.change()

	return e.Request, true, nil
}

// Get returns one request.
func (s *Store) Get(id RequestID) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.requests[id]
	if !ok {
		return Request{}, ErrUnknown
	}

	return e.view(), nil
}

// Waiting returns the requests that nobody answered yet, oldest first.
func (s *Store) Waiting() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	var requests []Request

	for _, e := range s.requests {
		if r := e.view(); r.State == StateWaiting {
			requests = append(requests, r)
		}
	}

	slices.SortFunc(requests, func(a, b Request) int { return a.Until.Compare(b.Until) })

	return requests
}

// Tried returns what this Store opened, or failed to open, and did not close.
// Only Tailscale knows if it is open.
func (s *Store) Tried() []Access {
	s.mu.Lock()
	defer s.mu.Unlock()

	maps.DeleteFunc(s.tried, func(_ place, a Access) bool {
		return !a.Until.IsZero() && !time.Now().Before(a.Until)
	})

	return slices.Collect(maps.Values(s.tried))
}

// Wait returns the device's request when somebody answers it, or as it stands
// after the time given.
func (s *Store) Wait(ctx context.Context, d Device, id RequestID, patience Duration) (Request, error) {
	r, err := s.Get(id)
	if err == nil && r.Device.ID != d.ID {
		return Request{}, ErrUnknown
	}

	if err != nil || r.State != StateWaiting || patience <= 0 {
		return r, err
	}

	s.mu.Lock()

	if s.waits[d.ID] >= maxWaits {
		s.mu.Unlock()

		return Request{}, ErrTooMany
	}

	s.waits[d.ID]++
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()

		if s.waits[d.ID]--; s.waits[d.ID] == 0 {
			delete(s.waits, d.ID)
		}
	}()

	enough := time.NewTimer(time.Duration(patience))
	defer enough.Stop()

	for {
		changed := s.Changed()
		left := time.Until(r.Until)

		if r, err = s.Get(id); err != nil || r.State != StateWaiting {
			return r, err
		}

		// Still waiting without time left: the answer under way changes it.
		var expired <-chan time.Time
		if left > 0 {
			expired = time.After(left)
		}

		select {
		case <-ctx.Done():
			return Request{}, ctx.Err()
		case <-enough.C:
			return s.Get(id)
		case <-expired:
		case <-changed:
		}
	}
}

// Decide answers a request. The first answer counts, except that the person
// who denied can still approve while the denial lasts.
func (s *Store) Decide(ctx context.Context, id RequestID, by Person, answer Decision) (Request, error) {
	s.answering <- struct{}{}
	defer func() { <-s.answering }()

	// The tap is done, whatever happens to the phone it came from.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apiTimeout)
	defer cancel()

	approve, isApproval := answer.(Approve)

	s.mu.Lock()

	e, ok := s.requests[id]
	if !ok {
		s.mu.Unlock()

		return Request{}, ErrUnknown
	}

	r := e.view()
	changedMind := r.State == StateDenied && !e.over() && isApproval && r.AnsweredBy.ID == by.ID
	e.busy = r.State == StateWaiting || changedMind
	s.mu.Unlock()

	if !e.busy {
		return r, ErrAnswered
	}

	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()

		e.busy = false
		s.change()
	}()

	if by.Node == r.Device.ID {
		return r, fmt.Errorf("%w: the device that asks cannot answer", ErrNotAllowed)
	}

	// The tap may have waited long for its turn.
	if err := s.cfg.Rights.MayAnswer(ctx, by, r.Level); err != nil {
		return r, err
	}

	state, until, name := StateDenied, time.Now().Add(denyFor), "deny"

	if isApproval {
		offer, err := s.cfg.Rights.Offer(ctx, r.Device, r.Level)
		if err != nil {
			return r, err
		}

		if approve.Offer != offer.Digest() {
			return s.reoffer(id, offer), ErrChanged
		}

		if !slices.Contains(offer.Choices(), approve.For) {
			return r, fmt.Errorf("%w: %s for %s", ErrInvalid, approve.For, r.Level)
		}

		r.Offer = offer
		state, until, name = StateOpen, time.Now().Add(time.Duration(approve.For)).Truncate(time.Second), "approve"

		if err := s.open(ctx, r, until, by); err != nil {
			return r, err
		}
	}

	s.metrics.answers.WithLabelValues(name).Inc()
	s.cfg.Log.InfoContext(ctx, "access answered", "answer", name, "request", id,
		"device", r.Device.Name, "level", r.Level, "person", by.Name, "until", until)

	s.mu.Lock()
	defer s.mu.Unlock()

	if isApproval {
		// Under another level's name, say, before the policy changed.
		s.end(r.Device.ID, r.Offer.Attr)
	}

	e.State, e.Until, e.AnsweredBy, e.Offer = state, until, by, r.Offer

	return e.view(), nil
}

// reoffer makes a request show what it opens now.
func (s *Store) reoffer(id RequestID, offer Offer) Request {
	s.mu.Lock()
	defer s.mu.Unlock()

	e := s.requests[id]
	e.Offer = offer

	return e.view()
}

// Stop returns when no answer is on its way to Tailscale, and lets none start
// after that. The process must not end before: an answer that opened access
// still has to confirm or undo it. Leave the tailnet first: the rights of the
// answers that queue here cannot be checked then, so each is refused at once.
func (s *Store) Stop() { s.answering <- struct{}{} }

// open sets the attribute and trusts it only after reading it back.
func (s *Store) open(ctx context.Context, r Request, until time.Time, by Person) error {
	p, a := place{r.Device.ID, r.Offer.Attr}, Access{Device: r.Device, Level: r.Level, Offer: r.Offer, Until: until}

	s.mu.Lock()
	s.tried[p] = a
	s.mu.Unlock()

	err := s.cfg.Attributes.Set(ctx, r.Device.ID, r.Offer.Attr, until, by.Name+": "+string(r.Reason))
	if err == nil {
		err = s.confirm(ctx, r, until)
	}

	if err == nil {
		return nil
	}

	failed := &OpenError{Err: err, MayBeOpen: s.remove(ctx, r.Device, r.Offer.Attr) != nil}

	s.metrics.tailscaleErrors.Inc()
	s.cfg.Log.ErrorContext(ctx, "opening access", "request", r.ID,
		"device", r.Device.Name, "level", r.Level, "person", by.Name, "may_be_open", failed.MayBeOpen, "err", err)

	s.mu.Lock()
	defer s.mu.Unlock()

	if failed.MayBeOpen {
		a.Until = time.Time{}
		s.tried[p] = a
	} else {
		// Also if an earlier approval opened it.
		s.end(r.Device.ID, r.Offer.Attr)
	}

	return failed
}

// remove takes an attribute away. It fails if that is still on, or with
// ErrUnclear.
func (s *Store) remove(ctx context.Context, d Device, a Attribute) error {
	// Each call gets time of its own: one that hung has used up what it had.
	call, cancel := context.WithTimeout(context.WithoutCancel(ctx), apiTimeout)
	defer cancel()

	err := s.cfg.Attributes.Delete(call, d.ID, a)
	if err == nil {
		return nil
	}

	call, cancel = context.WithTimeout(context.WithoutCancel(ctx), apiTimeout)
	defer cancel()

	on, readErr := s.cfg.Attributes.Get(call, d.ID)
	if readErr != nil {
		return fmt.Errorf("%w: %w", ErrUnclear, err)
	}

	if _, isOn := on[a]; isOn {
		return err
	}

	return nil
}

func (s *Store) confirm(ctx context.Context, r Request, until time.Time) error {
	on, err := s.cfg.Attributes.Get(ctx, r.Device.ID)
	if err != nil {
		return err
	}

	switch end, ok := on[r.Offer.Attr]; {
	case !ok:
		return fmt.Errorf("%w: Tailscale says that %s is not set", ErrInvalid, r.Offer.Attr)
	case end.Sub(until).Abs() > time.Minute:
		return fmt.Errorf("%w: Tailscale has the wrong end time for %s", ErrInvalid, r.Offer.Attr)
	default:
		return nil
	}
}

// Open returns the attributes of tsjit that are on now. A zero time has no end.
func (s *Store) Open(ctx context.Context, d Device) (map[Attribute]time.Time, error) {
	on, err := s.cfg.Attributes.Get(ctx, d.ID)
	// A caller that left is no failure of Tailscale.
	if err != nil && !errors.Is(ctx.Err(), context.Canceled) {
		s.metrics.tailscaleErrors.Inc()
	}

	return on, err
}

// end marks what opened an attribute as over. The caller holds mu, and calls
// change.
func (s *Store) end(d tailcfg.StableNodeID, a Attribute) {
	if e := s.opened(d, a); e != nil {
		e.State, e.Until = StateEnded, time.Now()
	}
}

// Close removes an attribute that opens a level on a device. It does not ask if
// the policy still offers the level: what is open must have a way to close.
func (s *Store) Close(ctx context.Context, d Device, l Level, a Attribute, by Person) error {
	s.answering <- struct{}{}
	defer func() { <-s.answering }()

	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), apiTimeout)
	defer cancel()

	if err := s.cfg.Rights.MayAnswer(ctx, by, l); err != nil {
		return err
	}

	err := s.remove(ctx, d, a)

	s.mu.Lock()

	if err == nil {
		s.end(d.ID, a)
		delete(s.tried, place{d.ID, a})
	}

	// Also if no request here opened it.
	s.change()
	s.mu.Unlock()

	if err != nil {
		s.metrics.tailscaleErrors.Inc()
		s.cfg.Log.ErrorContext(ctx, "closing access", "device", d.Name, "level", l, "person", by.Name, "err", err)

		return fmt.Errorf("closing access: %w", err)
	}

	s.metrics.answers.WithLabelValues("close").Inc()
	s.cfg.Log.InfoContext(ctx, "access closed", "device", d.Name, "level", l, "person", by.Name)

	return nil
}

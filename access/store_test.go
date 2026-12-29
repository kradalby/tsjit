package access

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/tailscaletest"
)

var (
	box    = Device{ID: "nBox", Name: "box", Addr: netip.MustParseAddr("100.64.0.1")}
	ada    = Person{ID: 1, Name: "Ada", Node: "nPhone"}
	grace  = Person{ID: 2, Name: "Grace", Node: "nTablet"}
	eve    = Person{ID: 3, Name: "Eve", Node: "nOther"} // may answer nothing
	deploy = Offer{Attr: "custom:jitDeploy", Opens: "Root on web", Max: Duration(2 * time.Hour)}
	half   = Approve{For: Duration(30 * time.Minute), Offer: deploy.Digest()}
)

// policyFake is what the policy gives box now. The tests change it. Like the real
// one, it answers only while its caller is there.
type policyFake map[Level]Offer

func (p policyFake) Offer(ctx context.Context, _ Device, l Level) (Offer, error) {
	o, ok := p[l]
	if !ok {
		return Offer{}, ErrNotAllowed
	}

	return o, ctx.Err()
}

func (p policyFake) MayAnswer(ctx context.Context, by Person, _ Level) error {
	if by.ID == eve.ID {
		return ErrNotAllowed
	}

	return ctx.Err()
}

type fixture struct {
	*Store

	api      *tailscaletest.API
	policy   policyFake
	registry *prometheus.Registry
	log      bytes.Buffer
	told     []Request
	tell     error
	// meanwhile, if set, happens while the approvers are told.
	meanwhile func(Request)
}

func (f *fixture) Notify(_ context.Context, r Request) error {
	f.told = append(f.told, r)
	if f.meanwhile != nil {
		f.meanwhile(r)
	}

	return f.tell
}

func newFixture(t testing.TB) *fixture {
	t.Helper()

	f := &fixture{api: &tailscaletest.API{}, registry: prometheus.NewRegistry(), policy: policyFake{"deploy": deploy, "critical": {
		Attr: "custom:jitCritical", Opens: "KVMs", Max: Duration(2 * time.Hour),
	}}}

	var err error

	f.Store, err = New(Config{
		Attributes: newTailscale(t, f.api),
		Rights:     f.policy,
		Notifier:   f,
		Registerer: f.registry,
		Log:        slog.New(slog.NewTextHandler(&f.log, nil)),
	})
	require.NoError(t, err)

	return f
}

func (f *fixture) ask(t testing.TB) Request {
	t.Helper()

	r, err := f.Ask(t.Context(), box, "deploy", "Deploy the page")
	require.NoError(t, err)

	return r
}

func (f *fixture) isSet() bool {
	_, ok := f.api.Attribute(box.ID, string(deploy.Attr))

	return ok
}

func TestAsk(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)

		require.Equal(t, StateWaiting, r.State)
		require.Equal(t, time.Now().Add(12*time.Hour), r.Until)
		require.Equal(t, deploy, r.Offer)
		require.Equal(t, []Request{r}, f.told)
		require.Equal(t, []Request{r}, f.Waiting())
		require.False(t, f.isSet())

		// A second agent on the device gets the same request, and nobody is
		// told twice.
		again := f.ask(t)
		require.Equal(t, r, again)
		require.Len(t, f.told, 1)

		other, err := f.Ask(t.Context(), box, "critical", "Reboot")
		require.NoError(t, err)
		require.NotEqual(t, r.ID, other.ID)
	})
}

func TestAskNotOffered(t *testing.T) {
	f := newFixture(t)

	_, err := f.Ask(t.Context(), box, "everything", "please")
	require.ErrorIs(t, err, ErrNotAllowed)
	require.Empty(t, f.told)
}

func TestNotifyFailureKeepsTheRequest(t *testing.T) {
	f := newFixture(t)
	f.tell = errors.New("no discord")

	r := f.ask(t)

	got, err := f.Get(r.ID)
	require.NoError(t, err)
	require.Equal(t, StateWaiting, got.State)
}

// The page has the request before Discord does.
func TestAnswerWhileTheApproversAreTold(t *testing.T) {
	for want, tt := range map[State]struct {
		answer Decision
		err    error
	}{
		StateOpen:   {answer: half},
		StateDenied: {answer: Deny{}, err: ErrDenied},
	} {
		t.Run(string(want), func(t *testing.T) {
			f := newFixture(t)
			f.meanwhile = func(r Request) {
				_, err := f.Decide(t.Context(), r.ID, ada, tt.answer)
				require.NoError(t, err)
			}

			r, err := f.Ask(t.Context(), box, "deploy", "Deploy the page")
			require.ErrorIs(t, err, tt.err)
			require.Equal(t, want, r.State)
		})
	}
}

func TestApprove(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)

		got, err := f.Decide(t.Context(), r.ID, ada, half)
		require.NoError(t, err)
		require.Equal(t, StateOpen, got.State)
		require.Equal(t, "Ada", got.AnsweredBy.Name)
		require.Equal(t, time.Now().Add(30*time.Minute), got.Until)
		require.Empty(t, f.Waiting())

		attr, ok := f.api.Attribute(box.ID, string(deploy.Attr))
		require.True(t, ok)
		require.True(t, attr.Expiry.Equal(got.Until))
		require.Equal(t, "Ada: Deploy the page", attr.Comment)

		// Asking again while it is open bothers nobody.
		again := f.ask(t)
		require.Equal(t, StateOpen, again.State)
		require.Equal(t, r.ID, again.ID)
		require.Len(t, f.told, 1)

		time.Sleep(30 * time.Minute) //nolint:forbidigo // the bubble's clock

		got, err = f.Get(r.ID)
		require.NoError(t, err)
		require.Equal(t, StateEnded, got.State)

		again = f.ask(t)
		require.Equal(t, StateWaiting, again.State)
		require.NotEqual(t, r.ID, again.ID)
	})
}

func TestDeny(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)

		got, err := f.Decide(t.Context(), r.ID, ada, Deny{})
		require.NoError(t, err)
		require.Equal(t, StateDenied, got.State)
		require.Equal(t, time.Now().Add(time.Hour), got.Until)
		require.False(t, f.isSet())

		again, err := f.Ask(t.Context(), box, "deploy", "please")
		require.ErrorIs(t, err, ErrDenied)
		require.Equal(t, got, again)

		// Another level is not denied.
		_, err = f.Ask(t.Context(), box, "critical", "please")
		require.NoError(t, err)

		// Nobody else can overrule it.
		_, err = f.Decide(t.Context(), r.ID, grace, half)
		require.ErrorIs(t, err, ErrAnswered)

		time.Sleep(time.Hour) //nolint:forbidigo // the bubble's clock

		_, err = f.Decide(t.Context(), r.ID, ada, half)
		require.ErrorIs(t, err, ErrAnswered)
		require.Equal(t, StateWaiting, f.ask(t).State)
	})
}

func TestDenierChangesTheirMind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)

		_, err := f.Decide(t.Context(), r.ID, ada, Deny{})
		require.NoError(t, err)

		got, err := f.Decide(t.Context(), r.ID, ada, half)
		require.NoError(t, err)
		require.Equal(t, StateOpen, got.State)
		require.True(t, f.isSet())
	})
}

func TestNobodyAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)

		time.Sleep(12 * time.Hour) //nolint:forbidigo // the bubble's clock

		got, err := f.Get(r.ID)
		require.NoError(t, err)
		require.Equal(t, StateExpired, got.State)
		require.Empty(t, f.Waiting())

		_, err = f.Decide(t.Context(), r.ID, ada, half)
		require.ErrorIs(t, err, ErrAnswered)
		require.False(t, f.isSet())

		// Old requests do not pile up.
		time.Sleep(25 * time.Hour) //nolint:forbidigo // the bubble's clock
		f.ask(t)

		_, err = f.Get(r.ID)
		require.ErrorIs(t, err, ErrUnknown)
	})
}

func TestDecideRefuses(t *testing.T) {
	for name, tt := range map[string]struct {
		change func(*fixture)
		person Person
		answer Decision
		want   error
	}{
		"a time that is not on a button": {answer: Approve{For: Duration(time.Hour), Offer: deploy.Digest()}, want: ErrInvalid},
		"more than the policy allows":    {answer: Approve{For: Duration(8 * time.Hour), Offer: deploy.Digest()}, want: ErrInvalid},
		"no time":                        {answer: Approve{Offer: deploy.Digest()}, want: ErrInvalid},
		"an offer that was not seen":     {answer: Approve{For: Duration(30 * time.Minute)}, want: ErrChanged},
		"a right that is gone": {
			change: func(f *fixture) { delete(f.policy, "deploy") },
			answer: half, want: ErrNotAllowed,
		},
		"a limit that went down": {
			change: func(f *fixture) {
				o := deploy
				o.Max = Duration(30 * time.Minute)
				f.policy["deploy"] = o
			},
			answer: Approve{For: Duration(2 * time.Hour), Offer: deploy.Digest()}, want: ErrChanged,
		},
		"the asking device": {person: Person{ID: 1, Name: "Ada", Node: box.ID}, answer: half, want: ErrNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			r := f.ask(t)

			if tt.change != nil {
				tt.change(f)
			}

			if tt.person == (Person{}) {
				tt.person = ada
			}

			_, err := f.Decide(t.Context(), r.ID, tt.person, tt.answer)
			require.ErrorIs(t, err, tt.want)
			require.False(t, f.isSet())

			got, err := f.Get(r.ID)
			require.NoError(t, err)
			require.Equal(t, StateWaiting, got.State)
		})
	}

	_, err := newFixture(t).Decide(t.Context(), newRequestID(), ada, half)
	require.ErrorIs(t, err, ErrUnknown)
}

func TestApproveAndDenyAtOnce(t *testing.T) {
	for range 50 {
		f := newFixture(t)
		r := f.ask(t)

		errs := make(chan error, 2)

		go func() {
			_, err := f.Decide(t.Context(), r.ID, ada, half)
			errs <- err
		}()
		go func() {
			_, err := f.Decide(t.Context(), r.ID, grace, Deny{})
			errs <- err
		}()

		first, second := <-errs, <-errs
		require.NotEqual(t, first == nil, second == nil, "one answer counts: %v, %v", first, second)
		require.ErrorIs(t, errors.Join(first, second), ErrAnswered)

		got, err := f.Get(r.ID)
		require.NoError(t, err)
		require.Equal(t, got.State == StateOpen, f.isSet())
	}
}

func TestApproveFails(t *testing.T) {
	for name, tt := range map[string]struct {
		breakIt func(*tailscaletest.API)
		says    string
		// left is what must be said about access that may still be open.
		left bool
	}{
		"not on the plan": {
			breakIt: func(a *tailscaletest.API) {
				a.Refuse(http.MethodPost, tailscaletest.PlanRefusal)
				a.Refuse(http.MethodDelete, tailscaletest.PlanRefusal)
			},
			says: tailscaletest.PlanRefusal,
		},
		"accepted but not set": {
			breakIt: func(a *tailscaletest.API) { a.Forget(true) },
			says:    "not set",
		},
		"set without an end": {
			breakIt: func(a *tailscaletest.API) { a.Endless(true) },
			says:    "wrong end time",
		},
		"set with a later end": {
			breakIt: func(a *tailscaletest.API) { a.Late(time.Minute + time.Second) },
			says:    "wrong end time",
		},
		"cannot be read back or removed": {
			breakIt: func(a *tailscaletest.API) {
				a.Refuse(http.MethodGet, "down")
				a.Refuse(http.MethodDelete, "down")
			},
			says: "down",
			left: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			r := f.ask(t)
			tt.breakIt(f.api)

			_, err := f.Decide(t.Context(), r.ID, ada, half)

			var failed *OpenError
			require.ErrorAs(t, err, &failed)
			require.Equal(t, tt.left, failed.MayBeOpen)
			require.ErrorContains(t, err, tt.says)
			require.Equal(t, tt.left, f.isSet())

			// The request waits on, for another try.
			got, err := f.Get(r.ID)
			require.NoError(t, err)
			require.Equal(t, StateWaiting, got.State)
		})
	}
}

// What an approval tried stays known, also if it failed: Tailscale may set the
// attribute all the same. That matters until the end that it would have.
func TestTried(t *testing.T) {
	for name, tt := range map[string]struct {
		breakIt func(*tailscaletest.API)
		after   int
	}{
		"opened":     {breakIt: func(*tailscaletest.API) {}},
		"undone":     {breakIt: func(a *tailscaletest.API) { a.Endless(true) }},
		"maybe open": {breakIt: func(a *tailscaletest.API) { a.Endless(true); a.Refuse(http.MethodDelete, "down") }, after: 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				r := f.ask(t)
				tt.breakIt(f.api)

				_, _ = f.Decide(t.Context(), r.ID, ada, half)
				require.Len(t, f.Tried(), 1)

				time.Sleep(30 * time.Minute) //nolint:forbidigo // the bubble's clock
				require.Len(t, f.Tried(), tt.after)

				f.api.Refuse(http.MethodDelete, "")
				require.NoError(t, f.Close(t.Context(), box, "deploy", deploy.Attr, ada))
				require.Empty(t, f.Tried())
			})
		})
	}
}

// The time that a lost answer costs must not be the time that the undo needs.
func TestApproveIsUndoneWhenTheAnswerIsLost(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				r := f.ask(t)
				f.api.Lose(method, true)
				// Without this, an answer that loses only the undo succeeds.
				f.api.Endless(true)

				_, err := f.Decide(t.Context(), r.ID, ada, half)

				var failed *OpenError
				require.ErrorAs(t, err, &failed)
				require.False(t, f.isSet())
				require.False(t, failed.MayBeOpen)
			})
		})
	}
}

// A phone that goes to sleep right after the tap must not leave half an answer.
func TestApproveOutlivesItsRequest(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := f.Decide(ctx, r.ID, ada, half)
	require.NoError(t, err)
	require.True(t, f.isSet())
}

func TestWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)
		start := time.Now()

		// Nothing happens.
		got, err := f.Wait(t.Context(), box, r.ID, Duration(50*time.Second))
		require.NoError(t, err)
		require.Equal(t, StateWaiting, got.State)
		require.Equal(t, 50*time.Second, time.Since(start))

		// An answer ends the wait at once.
		done := make(chan Request)
		go func() {
			got, _ := f.Wait(t.Context(), box, r.ID, MaxDuration)
			done <- got
		}()

		synctest.Wait()

		_, err = f.Decide(t.Context(), r.ID, ada, half)
		require.NoError(t, err)
		require.Equal(t, StateOpen, (<-done).State)
		require.Equal(t, 50*time.Second, time.Since(start))

		// There is nothing to wait for any more.
		got, err = f.Wait(t.Context(), box, r.ID, MaxDuration)
		require.NoError(t, err)
		require.Equal(t, StateOpen, got.State)
		require.Equal(t, 50*time.Second, time.Since(start))
	})
}

// An answer that comes just when a wait starts must not get lost. Only chance
// hits that moment, so this tries often.
func TestWaitWhileSomebodyAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()

		for range 1000 {
			f := newFixture(t)
			r := f.ask(t)

			var all sync.WaitGroup
			for range maxWaits {
				all.Go(func() { _, _ = f.Wait(t.Context(), box, r.ID, MaxDuration) })
			}

			_, err := f.Decide(t.Context(), r.ID, ada, Deny{})
			require.NoError(t, err)
			all.Wait()
		}

		require.Zero(t, time.Since(start))
	})
}

func TestWaitUntilExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)

		time.Sleep(time.Hour) //nolint:forbidigo // the bubble's clock

		start := time.Now()
		got, err := f.Wait(t.Context(), box, r.ID, MaxDuration)
		require.NoError(t, err)
		require.Equal(t, StateExpired, got.State)
		require.Equal(t, 11*time.Hour, time.Since(start))
	})
}

func TestWaitRefuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)

		// Another device learns nothing, not even that the request exists.
		got, err := f.Wait(t.Context(), Device{ID: "nOther"}, r.ID, 0)
		require.ErrorIs(t, err, ErrUnknown)
		require.Empty(t, got)

		ctx, cancel := context.WithCancel(t.Context())
		for range maxWaits {
			go func() { _, _ = f.Wait(ctx, box, r.ID, MaxDuration) }()
		}

		synctest.Wait()

		_, err = f.Wait(t.Context(), box, r.ID, Duration(time.Second))
		require.ErrorIs(t, err, ErrTooMany)

		// It holds up no other device.
		server := Device{ID: "nServer"}
		other, err := f.Ask(t.Context(), server, "deploy", "x")
		require.NoError(t, err)
		_, err = f.Wait(t.Context(), server, other.ID, Duration(time.Second))
		require.NoError(t, err)

		// Without waiting the state is always there.
		_, err = f.Wait(t.Context(), box, r.ID, 0)
		require.NoError(t, err)

		cancel()
		synctest.Wait()

		_, err = f.Wait(t.Context(), box, r.ID, Duration(time.Second))
		require.NoError(t, err)
	})
}

func TestClose(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	_, err := f.Decide(t.Context(), r.ID, ada, half)
	require.NoError(t, err)

	require.NoError(t, f.Close(t.Context(), box, "deploy", deploy.Attr, grace))
	require.False(t, f.isSet())

	got, err := f.Get(r.ID)
	require.NoError(t, err)
	require.Equal(t, StateEnded, got.State)

	require.Empty(t, f.Tried())

	// Closing twice is fine.
	require.NoError(t, f.Close(t.Context(), box, "deploy", deploy.Attr, grace))
}

// losable is a policy that takes the right to answer away.
type losable struct {
	Rights

	lost atomic.Bool
}

func (l *losable) MayAnswer(ctx context.Context, by Person, level Level) error {
	if l.lost.Load() {
		return ErrNotAllowed
	}

	return l.Rights.MayAnswer(ctx, by, level)
}

// An answer that waits for another one counts only if the right to it is still
// there when its turn comes.
func TestRightLostInTheQueue(t *testing.T) {
	for name, answer := range map[string]func(context.Context, *fixture, Request) error{
		"answer": func(ctx context.Context, f *fixture, r Request) error {
			_, err := f.Decide(ctx, r.ID, grace, Deny{})

			return err
		},
		"close": func(ctx context.Context, f *fixture, r Request) error {
			return f.Close(ctx, box, r.Level, r.Offer.Attr, grace)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				first := f.ask(t)
				second, err := f.Ask(t.Context(), box, "critical", "Reboot")
				require.NoError(t, err)

				rights := &losable{Rights: f.policy}
				f.cfg.Rights = rights
				f.api.Lose(http.MethodPost, true)

				queued := make(chan error)

				go func() { _, _ = f.Decide(t.Context(), first.ID, ada, half) }()

				synctest.Wait()

				go func() { queued <- answer(t.Context(), f, second) }()

				synctest.Wait()

				rights.lost.Store(true)
				require.ErrorIs(t, <-queued, ErrNotAllowed)
			})
		})
	}
}

func TestCloseWithoutTheRight(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	_, err := f.Decide(t.Context(), r.ID, ada, half)
	require.NoError(t, err)

	require.ErrorIs(t, f.Close(t.Context(), box, "deploy", deploy.Attr, eve), ErrNotAllowed)
	require.True(t, f.isSet())
}

// Like an approval: the phone may go to sleep right after the tap.
func TestCloseOutlivesItsRequest(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	_, err := f.Decide(t.Context(), r.ID, ada, half)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	require.NoError(t, f.Close(ctx, box, "deploy", deploy.Attr, ada))
	require.False(t, f.isSet())
}

// The log says who did what, also when it failed, but not why the agent asked.
func TestLog(t *testing.T) {
	f := newFixture(t)
	logs := func(message string, more ...string) {
		t.Helper()

		line := f.log.String()
		f.log.Reset()

		for _, want := range append(more, `msg="`+message+`"`, "device=box", "level=deploy") {
			require.Contains(t, line, want)
		}

		require.NotContains(t, line, "Deploy the page")
	}

	r := f.ask(t)
	logs("access requested", "request="+string(r.ID))

	f.api.Refuse(http.MethodPost, "down")

	_, err := f.Decide(t.Context(), r.ID, ada, half)
	require.Error(t, err)
	logs("opening access", "person=Ada", "err=")

	f.api.Refuse(http.MethodPost, "")

	_, err = f.Decide(t.Context(), r.ID, ada, half)
	require.NoError(t, err)
	logs("access answered", "answer=approve", "person=Ada")

	f.api.Refuse(http.MethodDelete, "down")
	require.Error(t, f.Close(t.Context(), box, "deploy", deploy.Attr, grace))
	logs("closing access", "person=Grace", "err=")

	f.api.Refuse(http.MethodDelete, "")
	require.NoError(t, f.Close(t.Context(), box, "deploy", deploy.Attr, grace))
	logs("access closed", "person=Grace")
}

// What failed counts once, unless the caller did not wait for it.
func TestTailscaleErrors(t *testing.T) {
	f := newFixture(t)
	f.api.Refuse(http.MethodGet, "down")
	f.api.Refuse(http.MethodDelete, "down")

	counts := func(want float64) {
		t.Helper()

		families, err := f.registry.Gather()
		require.NoError(t, err)

		got := -1.0

		for _, m := range families {
			if m.GetName() == "tsjit_tailscale_errors_total" {
				got = m.GetMetric()[0].GetCounter().GetValue()
			}
		}

		require.InDelta(t, want, got, 0)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := f.Open(ctx, box)
	require.Error(t, err)
	counts(0)

	_, err = f.Open(t.Context(), box)
	require.Error(t, err)
	counts(1)

	require.ErrorIs(t, f.Close(t.Context(), box, "deploy", deploy.Attr, ada), ErrUnclear)
	counts(2)
}

// Every change that a page shows must wake it.
func TestChanged(t *testing.T) {
	f := newFixture(t)
	woken := func(what string, change func()) {
		changed := f.Changed()
		change()

		select {
		case <-changed:
		default:
			require.Fail(t, "nobody was told", what)
		}
	}

	var r Request

	woken("ask", func() { r = f.ask(t) })

	quiet := f.Changed()

	f.ask(t)

	select {
	case <-quiet:
		require.Fail(t, "a second ask changes nothing")
	default:
	}

	woken("approve", func() {
		_, err := f.Decide(t.Context(), r.ID, ada, half)
		require.NoError(t, err)
	})
	woken("close", func() { require.NoError(t, f.Close(t.Context(), box, "deploy", deploy.Attr, grace)) })
}

func TestCloseFails(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	_, err := f.Decide(t.Context(), r.ID, ada, half)
	require.NoError(t, err)

	f.api.Refuse(http.MethodDelete, "down")
	err = f.Close(t.Context(), box, "deploy", deploy.Attr, ada)
	require.ErrorContains(t, err, "down")
	require.NotErrorIs(t, err, ErrUnclear)

	got, err := f.Get(r.ID)
	require.NoError(t, err)
	require.Equal(t, StateOpen, got.State)
}

// Tailscale may have closed it all the same.
func TestCloseReadsBackWhenTheAnswerIsLost(t *testing.T) {
	for name, tt := range map[string]struct {
		breakIt func(*tailscaletest.API)
		says    error
		want    State
	}{
		"closed":    {breakIt: func(*tailscaletest.API) {}, want: StateEnded},
		"not known": {breakIt: func(a *tailscaletest.API) { a.Refuse(http.MethodGet, "down") }, says: ErrUnclear, want: StateOpen},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				r := f.ask(t)

				_, err := f.Decide(t.Context(), r.ID, ada, half)
				require.NoError(t, err)

				f.api.Lose(http.MethodDelete, true)
				tt.breakIt(f.api)
				require.ErrorIs(t, f.Close(t.Context(), box, "deploy", deploy.Attr, ada), tt.says)

				got, err := f.Get(r.ID)
				require.NoError(t, err)
				require.Equal(t, tt.want, got.State)
			})
		})
	}
}

// A restart forgets requests, but not access.
func TestAskFindsAccessFromBeforeARestart(t *testing.T) {
	f := newFixture(t)
	until := time.Now().Add(time.Hour)
	f.api.Set(box.ID, string(deploy.Attr), tailscaletest.Attribute{Value: true, Expiry: until})

	r := f.ask(t)
	require.Equal(t, StateOpen, r.State)
	require.True(t, r.Until.Equal(until))
	require.Empty(t, r.ID)
	require.Empty(t, f.told)
}

// slowRead lets something happen between reading Tailscale and using that.
type slowRead struct {
	Attributes

	then func()
}

func (s *slowRead) Get(ctx context.Context, d tailcfg.StableNodeID) (map[Attribute]time.Time, error) {
	on, err := s.Attributes.Get(ctx, d)
	if then := s.then; then != nil {
		s.then = nil
		then()
	}

	return on, err
}

func TestAskWhileAnotherAskIsApproved(t *testing.T) {
	f := newFixture(t)

	var first Request

	f.cfg.Attributes = &slowRead{Attributes: f.cfg.Attributes, then: func() {
		first = f.ask(t)
		_, err := f.Decide(t.Context(), first.ID, ada, half)
		require.NoError(t, err)
	}}

	second := f.ask(t)
	require.Equal(t, StateOpen, second.State)
	require.Equal(t, first.ID, second.ID)
	require.True(t, f.isSet())

	got, err := f.Get(first.ID)
	require.NoError(t, err)
	require.Equal(t, StateOpen, got.State, "open, so not over")
}

func TestAskWhileTheAccessIsClosed(t *testing.T) {
	f := newFixture(t)
	first := f.ask(t)

	_, err := f.Decide(t.Context(), first.ID, ada, half)
	require.NoError(t, err)

	f.cfg.Attributes = &slowRead{Attributes: f.cfg.Attributes, then: func() {
		require.NoError(t, f.Close(t.Context(), box, "deploy", deploy.Attr, ada))
	}}

	require.Equal(t, StateWaiting, f.ask(t).State)
}

// A level that moved to another attribute is asked for anew. What is open under
// the old one does not end by that.
func TestAskAfterTheAttributeChanged(t *testing.T) {
	f := newFixture(t)
	first := f.ask(t)

	_, err := f.Decide(t.Context(), first.ID, ada, half)
	require.NoError(t, err)

	moved := deploy
	moved.Attr = "custom:jitNew"
	f.policy["deploy"] = moved

	second := f.ask(t)
	require.Equal(t, StateWaiting, second.State)
	require.Equal(t, second.ID, f.ask(t).ID)

	got, err := f.Get(first.ID)
	require.NoError(t, err)
	require.Equal(t, StateOpen, got.State)
	require.True(t, f.isSet())
}

// Two requests can wait for one attribute, if the policy moved it from one level
// to another between them. Only the last approval says what opened it.
func TestApproveTakesTheAttributeOver(t *testing.T) {
	f := newFixture(t)
	first := f.ask(t)

	delete(f.policy, "deploy")
	f.policy["critical"] = deploy

	second, err := f.Ask(t.Context(), box, "critical", "Reboot")
	require.NoError(t, err)
	_, err = f.Decide(t.Context(), second.ID, ada, half)
	require.NoError(t, err)

	f.policy["deploy"] = deploy
	_, err = f.Decide(t.Context(), first.ID, ada, half)
	require.NoError(t, err)

	got, err := f.Get(second.ID)
	require.NoError(t, err)
	require.Equal(t, StateEnded, got.State)

	opened := f.Tried()
	require.Len(t, opened, 1)
	require.Equal(t, first.Level, opened[0].Level)
}

// An undo removes the attribute, whoever opened it.
func TestUndoEndsWhatWasOpenBefore(t *testing.T) {
	f := newFixture(t)
	first := f.ask(t)

	delete(f.policy, "deploy")
	f.policy["critical"] = deploy

	second, err := f.Ask(t.Context(), box, "critical", "Reboot")
	require.NoError(t, err)
	_, err = f.Decide(t.Context(), second.ID, ada, half)
	require.NoError(t, err)

	f.policy["deploy"] = deploy
	f.api.Endless(true)

	_, err = f.Decide(t.Context(), first.ID, ada, half)
	require.Error(t, err)
	require.False(t, f.isSet())

	got, err := f.Get(second.ID)
	require.NoError(t, err)
	require.Equal(t, StateEnded, got.State)
}

// Someone removed the attribute in the admin console.
func TestAskAfterAccessWasRemovedElsewhere(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	_, err := f.Decide(t.Context(), r.ID, ada, half)
	require.NoError(t, err)
	require.NoError(t, newTailscale(t, f.api).Delete(t.Context(), box.ID, deploy.Attr))

	again := f.ask(t)
	require.Equal(t, StateWaiting, again.State)

	got, err := f.Get(r.ID)
	require.NoError(t, err)
	require.Equal(t, StateEnded, got.State)
}

// Someone gave the attribute another end in the admin console.
func TestAskTellsTheEndThatTailscaleHas(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	_, err := f.Decide(t.Context(), r.ID, ada, half)
	require.NoError(t, err)

	end := time.Now().Add(5 * time.Minute).Truncate(time.Second)
	require.NoError(t, newTailscale(t, f.api).Set(t.Context(), box.ID, deploy.Attr, end, "shorter"))

	again := f.ask(t)
	require.Equal(t, StateOpen, again.State)
	require.True(t, again.Until.Equal(end), "%s, not %s", again.Until, end)

	// Whoever waits hears the same.
	got, err := f.Get(r.ID)
	require.NoError(t, err)
	require.Equal(t, again, got)

	// Without an end it is not over.
	f.api.Set(box.ID, string(deploy.Attr), tailscaletest.Attribute{Value: true})
	require.Zero(t, f.ask(t).Until)

	got, err = f.Get(r.ID)
	require.NoError(t, err)
	require.Equal(t, StateOpen, got.State)
}

// The process ends after Stop, and an undo must not get lost with it.
func TestStopWaitsForTheUndo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		r := f.ask(t)
		f.api.Lose(http.MethodPost, true)

		go func() { _, _ = f.Decide(t.Context(), r.ID, ada, half) }()

		synctest.Wait()
		require.True(t, f.isSet())

		f.Stop()
		require.False(t, f.isSet())
	})
}

// The policy is read by address, so a request with an old one takes no approval.
func TestAskAgainFromAnotherAddress(t *testing.T) {
	f := newFixture(t)
	r := f.ask(t)

	moved := box
	moved.Addr = netip.MustParseAddr("100.64.0.9")

	again, err := f.Ask(t.Context(), moved, "deploy", "Deploy the page")
	require.NoError(t, err)
	require.Equal(t, r.ID, again.ID)

	got, err := f.Get(r.ID)
	require.NoError(t, err)
	require.Equal(t, moved, got.Device)
}

// A request that runs out while somebody answers it does not make way for a
// second one: the answer may still open it.
func TestAnswerAcrossExpiry(t *testing.T) {
	for name, denied := range map[string]bool{"waiting": false, "denied": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				r := f.ask(t)

				var want error

				if denied {
					var err error

					r, err = f.Decide(t.Context(), r.ID, ada, Deny{})
					require.NoError(t, err)

					want = ErrDenied
				}

				time.Sleep(time.Until(r.Until) - time.Second) //nolint:forbidigo // the bubble's clock
				f.api.Lose(http.MethodPost, true)

				done := make(chan error, 1)

				go func() {
					_, err := f.Decide(t.Context(), r.ID, ada, half)
					done <- err
				}()

				time.Sleep(2 * time.Second) //nolint:forbidigo // the bubble's clock

				got, err := f.Get(r.ID)
				require.NoError(t, err)
				require.Equal(t, r, got)

				again, err := f.Ask(t.Context(), box, "deploy", "again")
				require.ErrorIs(t, err, want)
				require.Equal(t, r, again)

				if !denied {
					require.Equal(t, []Request{r}, f.Waiting())
				}

				// Now it has run out, and the pages must hear that.
				changed := f.Changed()

				require.Error(t, <-done)
				synctest.Wait()

				select {
				case <-changed:
				default:
					require.Fail(t, "nobody was told")
				}

				require.NotEqual(t, r.ID, f.ask(t).ID)
			})
		})
	}
}

// Who waits hears what became of an answer that was under way when the request
// ran out, but waits no longer than they said.
func TestWaitAcrossExpiry(t *testing.T) {
	for name, tt := range map[string]struct {
		lose     string
		patience time.Duration
		want     State
		took     time.Duration
	}{
		"the answer fails": {lose: http.MethodPost, patience: 12 * time.Hour, want: StateExpired, took: apiTimeout},
		"patience ends":    {lose: http.MethodPost, patience: 10 * time.Second, want: StateWaiting, took: 10 * time.Second},
		"the answer opens": {patience: 12 * time.Hour, want: StateOpen, took: 5 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t)
				r := f.ask(t)

				time.Sleep(time.Until(r.Until) - time.Second) //nolint:forbidigo // the bubble's clock

				if tt.lose != "" {
					f.api.Lose(tt.lose, true)
				} else {
					f.cfg.Attributes = &slowRead{Attributes: f.cfg.Attributes, then: func() {
						time.Sleep(tt.took) //nolint:forbidigo // the bubble's clock
					}}
				}

				done := make(chan struct{})

				go func() {
					defer close(done)

					_, _ = f.Decide(t.Context(), r.ID, ada, half)
				}()

				synctest.Wait()

				start := time.Now()
				got, err := f.Wait(t.Context(), box, r.ID, Duration(tt.patience))
				require.NoError(t, err)
				require.Equal(t, tt.want, got.State)
				require.Equal(t, tt.took, time.Since(start))
				<-done
			})
		})
	}
}

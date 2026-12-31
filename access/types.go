// Package access holds requests for more access and turns an approval into a
// Tailscale posture attribute that expires.
package access

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"tailscale.com/tailcfg"
)

// ErrInvalid means that a value from outside breaks the rules of its type.
var ErrInvalid = errors.New("invalid value")

// MaxDuration is the longest that anything stays open, whatever a policy says.
const MaxDuration = Duration(12 * time.Hour)

const maxReason = 300

type (
	// Level is a name from the policy, such as "deploy".
	Level string
	// Attribute is a posture attribute that tsjit may set.
	Attribute string
	// RequestID names one request, such as "k7m2qxd4a5bcnpwz".
	RequestID string
	// Reason is what the agent wrote. Never trusted, never logged.
	Reason string
	// Duration reads and writes as "2h".
	Duration time.Duration
)

var (
	levelRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// The prefix keeps tsjit away from every attribute that is not its own.
	attributeRE = regexp.MustCompile(`^custom:jit[A-Za-z0-9]{1,40}$`)
	requestIDRE = regexp.MustCompile(`^[a-z2-7]{16}$`)
)

// UnmarshalText implements encoding.TextUnmarshaler.
func (l *Level) UnmarshalText(text []byte) error {
	if !levelRE.Match(text) {
		return fmt.Errorf("%w: level %q, want a-z, 0-9 and -", ErrInvalid, text)
	}

	*l = Level(text)

	return nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (a *Attribute) UnmarshalText(text []byte) error {
	if !attributeRE.Match(text) {
		return fmt.Errorf("%w: attribute %q, want custom:jit and a name", ErrInvalid, text)
	}

	*a = Attribute(text)

	return nil
}

func newRequestID() RequestID {
	return RequestID(strings.ToLower(rand.Text()[:16]))
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (id *RequestID) UnmarshalText(text []byte) error {
	if !requestIDRE.Match(text) {
		return fmt.Errorf("%w: request id", ErrInvalid)
	}

	*id = RequestID(text)

	return nil
}

// UnmarshalText implements encoding.TextUnmarshaler. The reason becomes one
// line without invisible or reordering characters: the approver must see what
// is there.
func (r *Reason) UnmarshalText(text []byte) error {
	if !utf8.Valid(text) {
		return fmt.Errorf("%w: reason is not UTF-8", ErrInvalid)
	}

	clean := strings.Join(strings.Fields(strings.Map(func(c rune) rune {
		// Fillers count as letters, variation selectors as marks, and an empty
		// Braille cell as a symbol. All of them can hide.
		if c == '\u2800' || unicode.In(c, unicode.C, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			return ' '
		}

		return c
	}, string(text))), " ")

	if n := utf8.RuneCountInString(clean); n == 0 || n > maxReason {
		return fmt.Errorf("%w: reason has %d characters, want 1 to %d", ErrInvalid, n, maxReason)
	}

	*r = Reason(clean)

	return nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := time.ParseDuration(string(text))
	if err != nil || v <= 0 {
		return fmt.Errorf("%w: duration %q, want for example 30m or 2h", ErrInvalid, text)
	}

	*d = Duration(v)

	return nil
}

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// String writes "2h", where time.Duration writes "2h0m0s".
func (d Duration) String() string {
	s := time.Duration(d).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}

	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}

	return s
}

// Offer is one level that a device may ask for.
type Offer struct {
	Attr Attribute `json:"attr"`
	// Opens says in plain words what the approver would open.
	Opens string   `json:"opens"`
	Max   Duration `json:"max"`
}

// Check refuses an offer that leaves something out or stays open too long.
func (o Offer) Check() error {
	switch {
	case o.Attr == "":
		return fmt.Errorf("%w: offer without attr", ErrInvalid)
	case strings.TrimSpace(o.Opens) == "":
		return fmt.Errorf("%w: offer without opens", ErrInvalid)
	case o.Max < Duration(time.Minute) || o.Max > MaxDuration:
		return fmt.Errorf("%w: offer with max %s, want 1m to %s", ErrInvalid, o.Max, MaxDuration)
	default:
		return nil
	}
}

// Digest names the offer as a person saw it, with the times to pick from.
func (o Offer) Digest() string {
	sum := sha256.Sum256([]byte(string(o.Attr) + " " + o.Max.String() + " " + o.Opens))

	return hex.EncodeToString(sum[:8])
}

// Choices are the times that an approver can pick.
func (o Offer) Choices() []Duration {
	var choices []Duration

	for _, d := range []time.Duration{30 * time.Minute, 2 * time.Hour, 8 * time.Hour} {
		if Duration(d) <= o.Max {
			choices = append(choices, Duration(d))
		}
	}

	if choices == nil {
		return []Duration{o.Max}
	}

	return choices
}

// Access is one level that is open on a device, or may be. A zero Until has no
// end.
type Access struct {
	Device Device
	Level  Level
	Offer  Offer
	Until  time.Time
}

// Device is a machine on the tailnet that asks.
type Device struct {
	ID   tailcfg.StableNodeID
	Name string
	// Addr finds the device's current grants again.
	Addr netip.Addr
}

// Person is who answers.
type Person struct {
	ID   tailcfg.UserID
	Name string
	// Node is the device they answer from.
	Node tailcfg.StableNodeID
	// Addr finds the person's current grants again.
	Addr netip.Addr
}

// State is where a request stands.
type State string

// The states of a request.
const (
	StateWaiting State = "waiting"
	StateOpen    State = "open"
	StateDenied  State = "denied"
	StateExpired State = "expired" // nobody answered
	StateEnded   State = "ended"   // the access is over
)

// Decision is a person's answer: Approve or Deny.
type Decision interface{ decision() }

type (
	// Approve opens the access for a time.
	Approve struct {
		For Duration
		// Offer is the Digest of the offer that the person saw.
		Offer string
	}
	// Deny refuses it.
	Deny struct{}
)

func (Approve) decision() {}
func (Deny) decision()    {}

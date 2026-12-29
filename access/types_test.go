package access

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLevelText(t *testing.T) {
	for text, ok := range map[string]bool{
		"deploy":                true,
		"db-read-2":             true,
		"":                      false,
		"Deploy":                false,
		"2fast":                 false,
		"a b":                   false,
		"a/b":                   false,
		strings.Repeat("a", 32): true,
		strings.Repeat("a", 33): false,
	} {
		var l Level

		err := l.UnmarshalText([]byte(text))
		require.Equal(t, ok, err == nil, "%q: %v", text, err)

		if ok {
			require.Equal(t, Level(text), l)
		} else {
			require.ErrorIs(t, err, ErrInvalid)
		}
	}
}

func TestAttributeText(t *testing.T) {
	for text, ok := range map[string]bool{
		"custom:jitDeploy":                     true,
		"custom:jit":                           false,
		"custom:other":                         false,
		"node:os":                              false,
		"custom:jitA/../../keys":               false,
		"custom:jit" + strings.Repeat("a", 40): true,
		"custom:jit" + strings.Repeat("a", 41): false,
	} {
		var a Attribute

		err := a.UnmarshalText([]byte(text))
		require.Equal(t, ok, err == nil, "%q: %v", text, err)
	}
}

func TestRequestIDText(t *testing.T) {
	id := newRequestID()

	var back RequestID
	require.NoError(t, back.UnmarshalText([]byte(id)))
	require.Equal(t, id, back)
	require.NotEqual(t, id, newRequestID())

	for _, text := range []string{"", "short", "../../etc", strings.ToUpper(string(id))} {
		require.ErrorIs(t, back.UnmarshalText([]byte(text)), ErrInvalid, text)
	}
}

func TestReasonText(t *testing.T) {
	for name, tt := range map[string]struct {
		in, want string
		ok       bool
	}{
		"plain":           {"Deploy the page", "Deploy the page", true},
		"trimmed":         {"  Deploy \n", "Deploy", true},
		"one line":        {"a\nb\tc", "a b c", true},
		"no bidi tricks":  {"a\u202eb\u2066c", "a b c", true},
		"no hidden runes": {"a\u200bb", "a b", true},
		"no filler":       {"a\u3164b\u115fc\uffa0d\u2800e", "a b c d e", true},
		"no hidden data":  {"a\ufe01\ufe0f\U000e0100\u034fb", "a b", true},
		"looks empty":     {"\u3164\u2800\ufe0f", "", false},
		"escaped later":   {"<b>x</b>", "<b>x</b>", true},
		"empty":           {"", "", false},
		"only blank":      {" \n ", "", false},
		"longest":         {strings.Repeat("ø", 300), strings.Repeat("ø", 300), true},
		"too long":        {strings.Repeat("ø", 301), "", false},
		"not text":        {"\xff", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			var r Reason

			err := r.UnmarshalText([]byte(tt.in))
			require.Equal(t, tt.ok, err == nil, "%v", err)

			if tt.ok {
				require.Equal(t, Reason(tt.want), r)
			}
		})
	}
}

func TestDurationText(t *testing.T) {
	for text, want := range map[string]time.Duration{
		"30m":   30 * time.Minute,
		"2h":    2 * time.Hour,
		"1h30m": 90 * time.Minute,
		"50s":   50 * time.Second,
	} {
		var d Duration
		require.NoError(t, d.UnmarshalText([]byte(text)))
		require.Equal(t, Duration(want), d)
		// What it writes is what it read.
		require.Equal(t, text, d.String())

		out, err := json.Marshal(d)
		require.NoError(t, err)
		require.JSONEq(t, `"`+text+`"`, string(out))
	}

	for _, text := range []string{"", "2", "-1h", "0s", "2 hours"} {
		var d Duration
		require.ErrorIs(t, d.UnmarshalText([]byte(text)), ErrInvalid, text)
	}
}

func TestOfferChoices(t *testing.T) {
	const (
		half  = Duration(30 * time.Minute)
		two   = Duration(2 * time.Hour)
		eight = Duration(8 * time.Hour)
	)

	for limit, want := range map[Duration][]Duration{
		Duration(10 * time.Minute): {Duration(10 * time.Minute)},
		half:                       {half},
		two:                        {half, two},
		Duration(5 * time.Hour):    {half, two},
		eight:                      {half, two, eight},
		MaxDuration:                {half, two, eight},
	} {
		require.Equal(t, want, Offer{Max: limit}.Choices(), limit.String())
	}
}

func TestOfferCheck(t *testing.T) {
	good := Offer{Attr: "custom:jitDeploy", Opens: "Root on web", Max: Duration(time.Hour)}
	require.NoError(t, good.Check())

	for name, change := range map[string]func(*Offer){
		"no attribute": func(o *Offer) { o.Attr = "" },
		"no words":     func(o *Offer) { o.Opens = " " },
		"no limit":     func(o *Offer) { o.Max = 0 },
		"too short":    func(o *Offer) { o.Max = Duration(time.Minute - 1) },
		"over 12 h":    func(o *Offer) { o.Max = MaxDuration + 1 },
	} {
		o := good
		change(&o)
		require.ErrorIs(t, o.Check(), ErrInvalid, name)
	}
}

package policy

import (
	"encoding/json/v2"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
)

const deployJSON = `{"attr":"custom:jitDeploy","opens":"Root on web","max":"2h"}`

var deploy = access.Offer{Attr: "custom:jitDeploy", Opens: "Root on web", Max: access.Duration(2 * time.Hour)}

func caps(values ...string) tailcfg.PeerCapMap {
	raw := make([]tailcfg.RawMessage, 0, len(values))
	for _, v := range values {
		raw = append(raw, tailcfg.RawMessage(v))
	}

	return tailcfg.PeerCapMap{Cap: raw}
}

func TestParse(t *testing.T) {
	elevated := access.Offer{Attr: "custom:jitElevated", Opens: "Orders", Max: access.Duration(8 * time.Hour)}

	for name, tt := range map[string]struct {
		caps tailcfg.PeerCapMap
		want Grant
	}{
		"nothing": {caps: nil},
		"request": {
			caps: caps(`{"request":{"deploy":` + deployJSON + `}}`),
			want: Grant{Request: map[access.Level]access.Offer{"deploy": deploy}},
		},
		"approve": {
			caps: caps(`{"approve":["elevated","deploy"]}`),
			want: Grant{Approve: []access.Level{"elevated", "deploy"}},
		},
		"values add up": {
			caps: caps(
				`{"request":{"deploy":`+deployJSON+`}}`,
				`{"request":{"elevated":{"attr":"custom:jitElevated","opens":"Orders","max":"8h"}}}`,
				`{"approve":["deploy"]}`,
			),
			want: Grant{
				Request: map[access.Level]access.Offer{"deploy": deploy, "elevated": elevated},
				Approve: []access.Level{"deploy"},
			},
		},
		"the same offer twice": {
			caps: caps(`{"request":{"deploy":`+deployJSON+`}}`, `{"request":{"deploy":`+deployJSON+`}}`),
			want: Grant{Request: map[access.Level]access.Offer{"deploy": deploy}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Parse(tt.caps)
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestParseRefuses(t *testing.T) {
	good := `{"approve":["deploy"]}`

	for name, bad := range map[string]string{
		"unknown field":       `{"approve":["deploy"],"until":"2026"}`,
		"unknown offer field": `{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"x","max":"2h","note":"y"}}}`,
		"wrong type":          `{"approve":"deploy"}`,
		"wrong case":          `{"Approve":["deploy"]}`,
		"not an object":       `true`,
		"null":                `null`,
		"null as level":       `{"approve":[null]}`,
		"null as offer":       `{"request":{"deploy":null}}`,
		"null as max":         `{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"x","max":null}}}`,
		"level name":          `{"approve":["De ploy"]}`,
		"level name in offer": `{"request":{"De ploy":` + deployJSON + `}}`,
		"foreign attribute":   `{"request":{"deploy":{"attr":"custom:other","opens":"x","max":"2h"}}}`,
		"too long":            `{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"x","max":"13h"}}}`,
		"number as time":      `{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"x","max":2}}}`,
		"no max":              `{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"x"}}}`,
		"no opens":            `{"request":{"deploy":{"attr":"custom:jitDeploy","max":"2h"}}}`,
		"two levels, one attribute": `{"request":{
			"deploy":` + deployJSON + `,
			"elevated":{"attr":"custom:jitDeploy","opens":"Orders","max":"2h"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			// One bad value takes the good ones with it.
			got, err := Parse(caps(good, bad))
			require.ErrorIs(t, err, ErrMalformed)
			require.Equal(t, Grant{}, got)
		})
	}

	_, err := Parse(caps(
		`{"request":{"deploy":`+deployJSON+`}}`,
		`{"request":{"deploy":{"attr":"custom:jitDeploy","opens":"Root on web","max":"1h"}}}`,
	))
	require.ErrorIs(t, err, ErrMalformed, "two offers for one level")
}

// Any grants add up to all that they give, in any order, or to nothing at all
// when one is broken or two do not agree.
func TestParseAddsUpOrRefuses(t *testing.T) {
	levels := rapid.SampledFrom([]access.Level{"critical", "deploy", "elevated"})
	offers := rapid.Custom(func(t *rapid.T) access.Offer {
		return access.Offer{
			Attr:  rapid.SampledFrom([]access.Attribute{"custom:jitA", "custom:jitB", "custom:jitC"}).Draw(t, "attr"),
			Opens: "Things",
			Max:   rapid.SampledFrom([]access.Duration{access.Duration(time.Hour), access.MaxDuration}).Draw(t, "max"),
		}
	})
	grants := rapid.Custom(func(t *rapid.T) Grant {
		return Grant{
			Request: rapid.MapOfN(levels, offers, 0, 2).Draw(t, "request"),
			Approve: rapid.SliceOfN(levels, 0, 2).Draw(t, "approve"),
		}
	})

	rapid.Check(t, func(t *rapid.T) {
		var values []string

		request, approve := map[access.Level]access.Offer{}, map[access.Level]bool{}
		owner, agree := map[access.Attribute]access.Level{}, true

		for _, g := range rapid.SliceOfN(grants, 0, 3).Draw(t, "grants") {
			v, err := json.Marshal(g)
			require.NoError(t, err)

			values = append(values, string(v))

			for level, offer := range g.Request {
				before, offered := request[level]
				other, owned := owner[offer.Attr]
				agree = agree && (!offered || before == offer) && (!owned || other == level)
				request[level], owner[offer.Attr] = offer, level
			}

			for _, level := range g.Approve {
				approve[level] = true
			}
		}

		if rapid.IntRange(0, 3).Draw(t, "broken") == 0 {
			agree = false
			key := rapid.StringMatching(`[a-z_]{1,8}`).Filter(func(k string) bool {
				return k != "request" && k != "approve"
			}).Draw(t, "unknown field")
			values = append(values, `{"approve":["deploy"],"`+key+`":true}`)
		}

		got, err := Parse(caps(rapid.Permutation(values).Draw(t, "order")...))
		if !agree {
			require.ErrorIs(t, err, ErrMalformed)
			require.Equal(t, Grant{}, got)

			return
		}

		require.NoError(t, err)
		require.Len(t, got.Request, len(request))

		for level, offer := range request {
			require.Equal(t, offer, got.Request[level])
		}

		for _, level := range []access.Level{"critical", "deploy", "elevated"} {
			require.Equal(t, approve[level], slices.Contains(got.Approve, level), level)
		}
	})
}

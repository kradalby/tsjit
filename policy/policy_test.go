package policy

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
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

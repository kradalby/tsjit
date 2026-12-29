package page

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kradalby/tsjit/access"
)

func TestSpoken(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * time.Minute: "30 min",
		time.Hour:        "1 hour",
		2 * time.Hour:    "2 hours",
		90 * time.Minute: "90 min",
		89 * time.Second: "1m29s",
	} {
		require.Equal(t, want, spoken(access.Duration(d)))
	}
}

// The server's clock is not always the one of the phone.
func TestClock(t *testing.T) {
	was := time.Local //nolint:gosmopolitan // what clock uses

	defer func() { time.Local = was }() //nolint:gosmopolitan,reassign // the same

	time.Local = time.FixedZone("CET", 3600) //nolint:gosmopolitan,reassign // the same

	require.Equal(t, "16:02 CET", clock(time.Date(2027, 1, 4, 15, 2, 0, 0, time.UTC)))
}

func TestLeft(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Minute:                    "0 min",
		29*time.Minute + 40*time.Second: "30 min",
		119 * time.Minute:               "119 min",
		150 * time.Minute:               "2.5 hours",
	} {
		require.Equal(t, want, left(d))
	}
}

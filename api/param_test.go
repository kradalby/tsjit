package api

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kradalby/tsjit/access"
)

func TestParamChecksItsValue(t *testing.T) {
	var p Param[access.Level, *access.Level]

	require.NoError(t, p.UnmarshalText([]byte("deploy")))
	require.Equal(t, access.Level("deploy"), p.Value)
	require.ErrorIs(t, p.UnmarshalText([]byte("De ploy")), access.ErrInvalid)
}

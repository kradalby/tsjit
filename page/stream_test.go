package page

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Text from an agent stays inside the data of its event.
func TestMessage(t *testing.T) {
	for _, br := range []string{"\n", "\r", "\r\n"} {
		_, data, _ := strings.Cut(message("a"+br+"event: fake"+br+br+"b"), "\n")
		require.Equal(t, "data: a\ndata: event: fake\ndata: \ndata: b\n\n", data)
	}
}

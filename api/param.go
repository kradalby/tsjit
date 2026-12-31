package api

import "encoding"

// Param is a path or query value of type T. Huma fills a named string or
// number directly, without the checks of its UnmarshalText; a struct it hands
// over.
type Param[T any, P interface {
	*T
	encoding.TextUnmarshaler
}] struct{ Value T }

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *Param[T, P]) UnmarshalText(text []byte) error { return P(&p.Value).UnmarshalText(text) }

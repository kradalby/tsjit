// Package tailscaletest is the part of the Tailscale API that tsjit uses, in
// memory. Headscale has no such API, so tests and the demo run against this.
package tailscaletest

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"tailscale.com/tailcfg"
)

// PlanRefusal is what Tailscale answers when the plan lacks the feature.
const PlanRefusal = "feature not available on current billing plan"

// Attribute is one that was set.
type Attribute struct {
	Value   any       `json:"value"`
	Expiry  time.Time `json:"expiry,omitzero"`
	Comment string    `json:"comment"`
}

// API holds attributes per device and removes them when they expire. The zero
// value works.
type API struct {
	mu      sync.Mutex
	devices map[tailcfg.StableNodeID]map[string]Attribute
	refuse  map[string]string
	lose    map[string]bool
	forget  bool
	endless bool
	late    time.Duration
	linger  time.Duration
	gone    map[tailcfg.StableNodeID]bool
}

// Refuse makes every call with method fail with 403 and message. An empty
// message ends that.
func (a *API) Refuse(method, message string) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.refuse == nil {
		a.refuse = map[string]string{}
	}

	a.refuse[method] = message
}

// Lose makes the API do every call with method, but never answer it.
func (a *API) Lose(method string, on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.lose == nil {
		a.lose = map[string]bool{}
	}

	a.lose[method] = on
}

// Forget makes the API accept an attribute without setting it.
func (a *API) Forget(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.forget = on
}

// Endless makes the API lose the expiry of an attribute.
func (a *API) Endless(on bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.endless = on
}

// Late makes the API store a later end than it was given.
func (a *API) Late(by time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.late = by
}

// Linger makes the API remove attributes only some time after their end, as
// Tailscale does.
func (a *API) Linger(d time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.linger = d
}

// Leave takes a device out of the tailnet, with its attributes.
func (a *API) Leave(device tailcfg.StableNodeID) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.gone == nil {
		a.gone = map[tailcfg.StableNodeID]bool{}
	}

	a.gone[device] = true
	delete(a.devices, device)
}

// Attribute returns what is set on a device now, if it has not ended.
func (a *API) Attribute(device tailcfg.StableNodeID, key string) (Attribute, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	attr, ok := a.devices[device][key]
	if !ok || !attr.Expiry.IsZero() && !time.Now().Before(attr.Expiry) {
		return Attribute{}, false
	}

	return attr, true
}

// Set puts an attribute on a device behind tsjit's back.
func (a *API) Set(device tailcfg.StableNodeID, key string, attr Attribute) {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.set(device, key, attr)
}

func (a *API) set(device tailcfg.StableNodeID, key string, attr Attribute) {
	if a.devices == nil {
		a.devices = map[tailcfg.StableNodeID]map[string]Attribute{}
	}

	if a.devices[device] == nil {
		a.devices[device] = map[string]Attribute{}
	}

	a.devices[device][key] = attr
}

func (a *API) expire(device tailcfg.StableNodeID) {
	for key, attr := range a.devices[device] {
		if !attr.Expiry.IsZero() && !time.Now().Before(attr.Expiry.Add(a.linger)) {
			delete(a.devices[device], key)
		}
	}
}

// Client calls the API without a network, so it also works in synctest.
func (a *API) Client() *http.Client { return &http.Client{Transport: a} }

// RoundTrip implements http.RoundTripper.
func (a *API) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}

	if r.Body == nil {
		r.Body = http.NoBody
	}

	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)

	a.mu.Lock()
	lost := a.lose[r.Method]
	a.mu.Unlock()

	if lost {
		<-r.Context().Done()

		return nil, r.Context().Err()
	}

	return w.Result(), nil
}

// ServeHTTP implements http.Handler.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v2/oauth/token", func(w http.ResponseWriter, _ *http.Request) {
		write(w, http.StatusOK, map[string]any{"access_token": "test", "token_type": "Bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/api/v2/device/{device}/attributes", a.attributes)
	mux.HandleFunc("/api/v2/device/{device}/attributes/{key}", a.attributes)
	mux.ServeHTTP(w, r)
}

func (a *API) attributes(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()

	device, key := tailcfg.StableNodeID(r.PathValue("device")), r.PathValue("key")

	if message := a.refuse[r.Method]; message != "" {
		write(w, http.StatusForbidden, map[string]string{"message": message})

		return
	}

	switch {
	case a.gone[device]:
		write(w, http.StatusNotFound, map[string]string{"message": "not found"})

		return
	case r.Method == http.MethodGet && key == "":
	case r.Method == http.MethodDelete && strings.HasPrefix(key, "custom:"):
		delete(a.devices[device], key)
	case r.Method == http.MethodPost && strings.HasPrefix(key, "custom:"):
		var attr Attribute
		if err := json.UnmarshalRead(r.Body, &attr); err != nil {
			write(w, http.StatusBadRequest, map[string]string{"message": "invalid request"})

			return
		}

		// Bytes, whatever the message of the real API says.
		if len(attr.Comment) > 200 {
			write(w, http.StatusBadRequest, map[string]string{"message": "'comment' needs to be 200 characters or less"})

			return
		}

		attr.Expiry = attr.Expiry.Add(a.late)
		if a.endless {
			attr.Expiry = time.Time{}
		}

		if !a.forget {
			a.set(device, key, attr)
		}
	default:
		write(w, http.StatusNotFound, map[string]string{"message": "not found"})

		return
	}

	a.expire(device)

	values, expiries := map[string]any{"node:os": "linux"}, map[string]time.Time{}
	for k, attr := range a.devices[device] {
		values[k] = attr.Value

		if !attr.Expiry.IsZero() {
			expiries[k] = attr.Expiry
		}
	}

	write(w, http.StatusOK, map[string]any{"attributes": values, "expiries": expiries})
}

func write(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, body) //nolint:errchkjson // a fake
}

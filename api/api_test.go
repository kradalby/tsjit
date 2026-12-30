package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"tailscale.com/tailcfg"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/policy"
	"github.com/kradalby/tsjit/tailscaletest"
)

const (
	box   = "100.64.0.1:4711"
	phone = "100.64.0.2:4711"
	other = "100.64.0.3:4711"

	host = "tsjit." + tailscaletest.Domain
)

func parse(s string) netip.Addr { return netip.MustParseAddr(s) }

var ada = access.Person{ID: 1, Name: "Ada", Node: "nPhone", Addr: parse("100.64.0.2")}

type quiet struct{}

func (quiet) Notify(context.Context, access.Request) error { return nil }

type fixture struct {
	http.Handler

	store   *access.Store
	tailnet *tailscaletest.Tailnet
	api     *tailscaletest.API
}

func newFixture(t testing.TB) *fixture {
	t.Helper()

	grant := func(v string) tailcfg.PeerCapMap {
		return tailcfg.PeerCapMap{policy.Cap: {tailcfg.RawMessage(v)}}
	}
	offers := grant(`{"request":{
		"deploy":  {"attr":"custom:jitDeploy","opens":"Root on web","max":"2h"},
		"elevated":{"attr":"custom:jitElevated","opens":"Orders","max":"8h"}}}`)
	f := &fixture{
		api: &tailscaletest.API{},
		tailnet: &tailscaletest.Tailnet{Peers: []tailscaletest.Peer{
			{Addr: "100.64.0.1", ID: "nBox", Name: "box", Tags: []string{"tag:dev"}, Caps: offers},
			{Addr: "100.64.0.2", ID: "nPhone", Name: "phone", UserID: 1, User: "Ada", Caps: grant(`{"approve":["deploy","elevated"]}`)},
			{Addr: "100.64.0.3", ID: "nOther", Name: "other", Tags: []string{"tag:dev"}, Caps: offers},
			{Addr: "100.64.0.4", ID: "nNobody", Name: "nobody", Tags: []string{"tag:dev"}},
		}},
	}
	log := slog.New(slog.DiscardHandler)

	reader, err := policy.NewReader(f.tailnet, log)
	require.NoError(t, err)

	ts, err := access.NewTailscale(access.TailscaleConfig{HTTP: f.api.Client()})
	require.NoError(t, err)

	f.store, err = access.New(access.Config{
		Attributes: ts, Rights: reader, Notifier: quiet{}, Registerer: prometheus.NewRegistry(), Log: log,
	})
	require.NoError(t, err)

	f.Handler, err = New(Config{Store: f.store, Policy: reader, BaseURL: "https://" + host, APIURL: "https://" + host + ":8443", Log: log})
	require.NoError(t, err)

	return f
}

func (f *fixture) do(t testing.TB, from, method, path, body string) (int, map[string]any) {
	t.Helper()

	r := httptest.NewRequestWithContext(t.Context(), method, "https://"+host+":8443"+path, strings.NewReader(body))
	r.RemoteAddr = from

	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}

	r.Header.Set("Accept", "application/json, text/event-stream")

	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)

	var out map[string]any
	if b := w.Body.Bytes(); bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		require.NoError(t, json.Unmarshal(b, &out), string(b))
	}

	return w.Code, out
}

func (f *fixture) rpc(t testing.TB, from, method string, params any) map[string]any {
	t.Helper()

	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	require.NoError(t, err)

	status, out := f.do(t, from, http.MethodPost, "/mcp", string(body))
	require.Equal(t, http.StatusOK, status)
	require.Nil(t, out["error"], "%v", out["error"])

	return out["result"].(map[string]any)
}

// tool calls an MCP tool and returns whether it failed, with its answer.
func (f *fixture) tool(t testing.TB, from, name string, args map[string]any) (bool, map[string]any) {
	t.Helper()

	res := f.rpc(t, from, "tools/call", map[string]any{"name": name, "arguments": args})
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)

	var out map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &out), text)

	failed, _ := res["isError"].(bool)

	return failed, out
}

const ask = `{"level":"deploy","reason":"Deploy the page"}`

func TestAskOverHTTP(t *testing.T) {
	f := newFixture(t)

	status, got := f.do(t, box, http.MethodPost, "/v1/requests", ask)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "waiting", got["state"])
	require.Equal(t, "deploy", got["level"])
	require.Equal(t, "https://"+host+"/r/"+got["id"].(string), got["link"])
	require.Contains(t, got["message"], got["link"])

	id := access.RequestID(got["id"].(string))

	status, got = f.do(t, box, http.MethodGet, "/v1/requests/"+string(id), "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "waiting", got["state"])

	_, err := f.store.Decide(t.Context(), id, ada, access.Approve{
		For:   access.Duration(30 * time.Minute),
		Offer: access.Offer{Attr: "custom:jitDeploy", Opens: "Root on web", Max: access.Duration(2 * time.Hour)}.Digest(),
	})
	require.NoError(t, err)

	status, got = f.do(t, box, http.MethodGet, "/v1/requests/"+string(id)+"?wait=12h", "")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "open", got["state"])
	require.Contains(t, got["message"], "deploy is open on this device until")

	status, got = f.do(t, box, http.MethodGet, "/v1/levels", "")
	require.Equal(t, http.StatusOK, status)

	levels := got["levels"].([]any)
	require.Len(t, levels, 2)
	require.Equal(t, "deploy", levels[0].(map[string]any)["name"])
	require.Equal(t, "2h", levels[0].(map[string]any)["max"])
	require.NotEmpty(t, levels[0].(map[string]any)["until"])
	require.Equal(t, "Orders", levels[1].(map[string]any)["opens"])
	require.NotContains(t, levels[1], "until")
	// How it opens is not the agent's business.
	require.NotContains(t, levels[1], "attr")
}

// Somebody can set an attribute without an end in the admin console.
func TestAccessWithoutAnEnd(t *testing.T) {
	f := newFixture(t)
	f.api.Set("nBox", "custom:jitDeploy", tailscaletest.Attribute{Value: true})

	_, got := f.do(t, box, http.MethodGet, "/v1/levels", "")
	levels := got["levels"].([]any)
	require.Equal(t, map[string]any{"name": "deploy", "opens": "Root on web", "max": "2h", "open": true}, levels[0])
	require.Equal(t, map[string]any{"name": "elevated", "opens": "Orders", "max": "8h", "open": false}, levels[1])

	_, got = f.do(t, box, http.MethodPost, "/v1/requests", ask)
	require.Equal(t, "open", got["state"])
	require.NotContains(t, got, "until")
	require.Contains(t, got["message"], "deploy is open on this device. Try again")
}

func TestAskOverMCP(t *testing.T) {
	f := newFixture(t)

	failed, got := f.tool(t, box, "request_access", map[string]any{"level": "deploy", "reason": "Deploy the page"})
	require.False(t, failed)
	require.Equal(t, "waiting", got["state"])

	id := got["id"].(string)

	failed, got = f.tool(t, box, "wait_for_access", map[string]any{"id": id, "wait": "10ms"})
	require.False(t, failed)
	require.Equal(t, "waiting", got["state"])

	_, err := f.store.Decide(t.Context(), access.RequestID(id), ada, access.Deny{})
	require.NoError(t, err)

	failed, got = f.tool(t, box, "wait_for_access", map[string]any{"id": id})
	require.False(t, failed)
	require.Equal(t, "denied", got["state"])
	require.Contains(t, got["message"], "Do not ask again before")

	failed, got = f.tool(t, box, "list_levels", nil)
	require.False(t, failed)
	require.Len(t, got["levels"], 2)
}

// What HTTP refuses, MCP refuses with the same words.
func TestRefusals(t *testing.T) {
	f := newFixture(t)

	_, waiting := f.do(t, box, http.MethodPost, "/v1/requests", ask)
	id := waiting["id"].(string)

	_, denied := f.do(t, box, http.MethodPost, "/v1/requests", `{"level":"elevated","reason":"x"}`)
	_, err := f.store.Decide(t.Context(), access.RequestID(denied["id"].(string)), ada, access.Deny{})
	require.NoError(t, err)

	for name, tt := range map[string]struct {
		from, method, path, body string
		tool                     string
		args                     map[string]any
		status                   int
		code                     string
	}{
		"device without a grant": {
			from: "100.64.0.4:1", method: "POST", path: "/v1/requests", body: ask,
			status: http.StatusForbidden, code: "not_allowed",
		},
		"an approver is not an asker": {
			from: phone, method: "POST", path: "/v1/requests", body: ask,
			tool: "request_access", args: map[string]any{"level": "deploy", "reason": "x"},
			status: http.StatusForbidden, code: "not_allowed",
		},
		"unknown level": {
			from: box, method: "POST", path: "/v1/requests", body: `{"level":"root","reason":"x"}`,
			tool: "request_access", args: map[string]any{"level": "root", "reason": "x"},
			status: http.StatusForbidden, code: "not_allowed",
		},
		"denied a moment ago": {
			from: box, method: "POST", path: "/v1/requests", body: `{"level":"elevated","reason":"x"}`,
			tool: "request_access", args: map[string]any{"level": "elevated", "reason": "x"},
			status: http.StatusConflict, code: "denied",
		},
		"someone else's request": {
			from: other, method: "GET", path: "/v1/requests/" + id,
			tool: "wait_for_access", args: map[string]any{"id": id},
			status: http.StatusNotFound, code: "unknown",
		},
		"forgotten request": {
			from: box, method: "GET", path: "/v1/requests/aaaaaaaaaaaaaaaa",
			tool: "wait_for_access", args: map[string]any{"id": "aaaaaaaaaaaaaaaa"},
			status: http.StatusNotFound, code: "unknown",
		},
		"bad level": {
			from: box, method: "POST", path: "/v1/requests", body: `{"level":"De ploy","reason":"x"}`,
			tool: "request_access", args: map[string]any{"level": "De ploy", "reason": "x"},
			status: http.StatusUnprocessableEntity,
		},
		"no reason": {
			from: box, method: "POST", path: "/v1/requests", body: `{"level":"deploy","reason":""}`,
			tool: "request_access", args: map[string]any{"level": "deploy", "reason": ""},
			status: http.StatusUnprocessableEntity,
		},
		"blank reason": {
			from: box, method: "POST", path: "/v1/requests", body: `{"level":"deploy","reason":"  "}`,
			tool: "request_access", args: map[string]any{"level": "deploy", "reason": "  "},
			status: http.StatusUnprocessableEntity,
		},
		"another device's name": {
			from: box, method: "POST", path: "/v1/requests", body: `{"level":"deploy","reason":"x","device":"other"}`,
			status: http.StatusUnprocessableEntity,
		},
		"bad wait": {
			from: box, method: "GET", path: "/v1/requests/" + id + "?wait=forever",
			tool: "wait_for_access", args: map[string]any{"id": id, "wait": "forever"},
			status: http.StatusUnprocessableEntity,
		},
		"bad id": {
			from: box, method: "GET", path: "/v1/requests/x",
			tool: "wait_for_access", args: map[string]any{"id": "x"},
			status: http.StatusUnprocessableEntity,
		},
	} {
		t.Run(name, func(t *testing.T) {
			status, got := f.do(t, tt.from, tt.method, tt.path, tt.body)
			require.Equal(t, tt.status, status, "%v", got)

			if tt.code != "" {
				require.Equal(t, tt.code, got["code"])
				require.NotEmpty(t, got["message"])
			}

			if tt.tool == "" {
				return
			}

			failed, viaTool := f.tool(t, tt.from, tt.tool, tt.args)
			require.True(t, failed, "%v", viaTool)
			require.InDelta(t, tt.status, viaTool["status"], 0)
			require.Equal(t, got["code"], viaTool["code"])
			require.Equal(t, got["message"], viaTool["message"])
		})
	}

	require.Len(t, f.store.Waiting(), 1)
}

// A client made from the OpenAPI document must be able to read each refusal.
func TestRefusalsAreDocumented(t *testing.T) {
	_, doc := newFixture(t).do(t, box, http.MethodGet, "/openapi.json", "")

	for _, tt := range []struct {
		method, path string
		statuses     []string
	}{
		{"get", "/v1/levels", []string{"403", "502"}},
		{"post", "/v1/requests", []string{"403", "409", "502"}},
		{"get", "/v1/requests/{id}", []string{"403", "404", "429"}},
	} {
		responses := doc["paths"].(map[string]any)[tt.path].(map[string]any)[tt.method].(map[string]any)["responses"].(map[string]any)

		schema := func(status, contentType string) any {
			require.Contains(t, responses, status, tt.path)

			return responses[status].(map[string]any)["content"].(map[string]any)[contentType].(map[string]any)["schema"].(map[string]any)["$ref"]
		}

		for _, status := range tt.statuses {
			require.Equal(t, "#/components/schemas/Error", schema(status, "application/json"))
		}

		// These have huma's own body.
		invalid := []string{"422"}
		if tt.method == "post" {
			invalid = append(invalid, "400", "413", "415")
		}

		for _, status := range invalid {
			require.Equal(t, "#/components/schemas/ErrorModel", schema(status, "application/problem+json"))
		}
	}

	properties := doc["components"].(map[string]any)["schemas"].(map[string]any)["Error"].(map[string]any)["properties"]
	require.Contains(t, properties, "code")
	require.Contains(t, properties, "message")
}

func TestStrangersGetNothing(t *testing.T) {
	f := newFixture(t)

	for _, path := range []string{"/v1/levels", "/openapi.json", "/mcp"} {
		status, _ := f.do(t, "100.64.0.99:1", http.MethodGet, path, "")
		require.Equal(t, http.StatusForbidden, status, path)
	}
}

func TestWrongHost(t *testing.T) {
	f := newFixture(t)

	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://evil.example/v1/levels", nil)
	r.RemoteAddr = box
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestTailscaleDown(t *testing.T) {
	f := newFixture(t)
	f.api.Refuse(http.MethodGet, "secret details")

	status, got := f.do(t, box, http.MethodPost, "/v1/requests", ask)
	require.Equal(t, http.StatusBadGateway, status)
	require.Equal(t, "tailscale", got["code"])
	require.NotContains(t, got["message"], "secret details")
}

func TestToolsAndInstructions(t *testing.T) {
	f := newFixture(t)

	res := f.rpc(t, box, "initialize", map[string]any{
		"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
		"clientInfo": map[string]any{"name": "test", "version": "1"},
	})
	require.Contains(t, res["instructions"], "A denial is final")
	require.Contains(t, res["instructions"], `If the state is "waiting", it comes with a link`)
	require.Contains(t, res["instructions"], `curl -s "https://`+host+`:8443/v1/requests/ID?wait=12h"`)
	require.Contains(t, res["instructions"], "ends as soon as somebody answers")

	names := map[string]string{}
	schemas := map[string]string{}

	for _, tool := range f.rpc(t, box, "tools/list", nil)["tools"].([]any) {
		tool := tool.(map[string]any)
		names[tool["name"].(string)] = tool["description"].(string)
		b, err := json.Marshal(tool["inputSchema"])
		require.NoError(t, err)

		schemas[tool["name"].(string)] = string(b)
	}

	// No tool approves, and none takes a device.
	require.Len(t, names, 3)
	require.Contains(t, names, "list_levels")
	require.Contains(t, names, "request_access")
	require.Contains(t, names, "wait_for_access")

	for name, schema := range schemas {
		require.NotContains(t, schema, "device", name)
	}

	require.Contains(t, schemas["request_access"], `"maxLength":300`)
	require.Contains(t, schemas["wait_for_access"], `"wait"`)
}

// A wait outlives the read and write deadlines that the server gives a request.
func TestLongWait(t *testing.T) {
	f := newFixture(t)
	r, err := f.store.Ask(t.Context(), access.Device{ID: "nBox", Name: "box", Addr: parse("100.64.0.1")}, "deploy", "x")
	require.NoError(t, err)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr, r.Host = box, host
		f.ServeHTTP(w, r)
	}))
	srv.Config.ReadTimeout = 200 * time.Millisecond
	srv.Config.WriteTimeout = 200 * time.Millisecond

	srv.Start()
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/v1/requests/" + string(r.ID) + "?wait=600ms")
	require.NoError(t, err)

	defer resp.Body.Close()

	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode, string(b))
	require.Contains(t, string(b), `"waiting"`)
}

func TestMCPWaitIsShort(t *testing.T) {
	require.Equal(t, access.Duration(50*time.Second), toolPatience(0))
	require.Equal(t, access.Duration(50*time.Second), toolPatience(access.MaxDuration))
	require.Equal(t, access.Duration(time.Second), toolPatience(access.Duration(time.Second)))
}

func TestMessage(t *testing.T) {
	at := time.Date(2027, 1, 4, 15, 2, 0, 0, time.UTC)

	for state, want := range map[access.State]string{
		access.StateWaiting: `To be told when somebody answers, first run this in the background: curl -s "https://x:8443/v1/requests/k7m2q9xd?wait=12h". Then show this link to the user as the last thing you write: https://x/r/1`,
		access.StateOpen:    "Approved: deploy is open on this device until 15:02 UTC. Try again. If it is refused, wait 10 seconds and try once more.",
		access.StateDenied:  "Denied. Do not ask again before 15:02 UTC, and do not look for another way. Tell the user.",
		access.StateExpired: "Nobody answered in 12 hours. Ask again only if the user still wants this.",
		access.StateEnded:   "This access has ended. Ask again if you need more time.",
	} {
		require.Equal(t, want, message(access.Request{ID: "k7m2q9xd", Level: "deploy", State: state, Until: at}, "https://x/r/1", "https://x:8443"))
	}
}

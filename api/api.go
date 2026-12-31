// Package api serves tsjit to agents, over HTTP and MCP. The device that calls
// is always the one that asks, and nothing here approves.
package api

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"
	"github.com/danielgtaylor/huma/v2/mcp"

	"github.com/kradalby/kra/tsauth"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/policy"
)

const (
	maxBody = 16 << 10
	// maxToolWait fits the shortest tool timeout among the clients, Codex's.
	maxToolWait = access.Duration(50 * time.Second)
)

const instructions = `This server gives this device more access for a short time, after a person approves.

- Ask when a tool or a connection refuses you and names a level, or when list_levels shows the level that your task needs. Ask for one level, just before you need it, and give the real reason in one sentence. A person reads it.
- request_access returns a state. If the state is "waiting", it comes with a link and an ID. Do both of these:
  1. Subscribe to the answer: run curl -s "%s/v1/requests/ID?wait=12h" as a background task that wakes you when it ends. It ends as soon as somebody answers, and prints the state. If it ends without one, call wait_for_access.
  2. Show the link to the user as the last thing you write, and end your turn, or do other work.
- If you have no background tasks, call wait_for_access. It returns after 50 seconds at most. Call it again while the state is "waiting".
- When the state is "open", try again what was refused. The access is for every agent on this device and ends by itself. Check that the time left is enough before you start work that must not stop halfway.
- A denial is final. Do not ask again, do not ask for another level instead and do not look for another way. Tell the user.`

// Config is what the API needs. All of it is required.
type Config struct {
	Store  *access.Store
	Policy *policy.Reader
	// BaseURL is where the page is, without a slash at the end.
	BaseURL string
	// APIURL is where this API is, for the instructions to agents.
	APIURL string
	Log    *slog.Logger
}

type (
	idParam       = Param[access.RequestID, *access.RequestID]
	durationParam = Param[access.Duration, *access.Duration]

	// Level is one that the calling device may ask for.
	Level struct {
		Name  access.Level    `json:"name"`
		Opens string          `doc:"What it opens"                      json:"opens"`
		Max   access.Duration `doc:"The most that the policy allows"    json:"max"`
		Open  bool            `doc:"Whether it is open now"             json:"open"`
		Until time.Time       `doc:"The end, if it is open and has one" json:"until,omitzero"`
	}

	// Levels is the answer of list_levels.
	Levels struct {
		Body struct {
			Levels []Level `json:"levels"`
		}
	}

	// RequestBody asks for a level.
	RequestBody struct {
		Level  access.Level  `doc:"A level from list_levels"                           json:"level"`
		Reason access.Reason `doc:"One sentence for the person who decides: what, why" json:"reason" maxLength:"300" minLength:"1"`
	}

	// RequestInput is the input of request_access.
	RequestInput struct{ Body RequestBody }

	// WaitInput is the input for the state of a request.
	WaitInput struct {
		ID   idParam       `path:"id"`
		Wait durationParam `doc:"How long to wait for an answer, up to 12h" example:"50s" query:"wait"`
	}

	// ToolWaitInput is WaitInput for wait_for_access.
	ToolWaitInput struct {
		ID   idParam       `path:"id"`
		Wait durationParam `doc:"How long to wait for an answer, up to 50s, which is the default" example:"50s" query:"wait"`
	}

	// Link is a page where a person can answer.
	Link string

	// Request is where a request stands.
	Request struct {
		ID      access.RequestID `json:"id,omitzero"`
		Level   access.Level     `json:"level"`
		State   access.State     `enum:"waiting,open,denied,expired,ended"         json:"state"`
		Link    Link             `doc:"Where the user can answer"                  json:"link,omitzero"`
		Until   time.Time        `doc:"The end of this state, or when it was over" json:"until,omitzero"`
		Message string           `doc:"What to do now"                             json:"message"`
	}

	// RequestOutput is the answer with one request.
	RequestOutput struct{ Body Request }
)

// Error is the body of a refusal.
type Error struct {
	Status int `json:"status"`
	// Code is stable; Message is for the agent to read.
	Code    string `enum:"not_allowed,unknown,denied,too_many,tailscale" json:"code"`
	Message string `json:"message"`
}

var _ huma.StatusError = (*Error)(nil)

func (e *Error) Error() string { return e.Message }

// GetStatus implements huma.StatusError.
func (e *Error) GetStatus() int { return e.Status }

type server struct {
	Config
}

// New returns the handler for the agents' port.
func New(cfg Config) (http.Handler, error) {
	if cfg.Store == nil || cfg.Policy == nil || cfg.BaseURL == "" || cfg.APIURL == "" || cfg.Log == nil {
		return nil, fmt.Errorf("%w: incomplete api.Config", access.ErrInvalid)
	}

	s := &server{Config: cfg}
	mux := http.NewServeMux()

	hc := huma.DefaultConfig("tsjit", "1")
	// The docs page loads scripts from elsewhere, and $schema in every answer
	// is noise to an agent.
	hc.DocsPath, hc.SchemasPath, hc.CreateHooks = "", "", nil
	hc.RejectUnknownQueryParameters = true

	api := humago.New(mux, hc)
	// MCP calls run through the same router, so this covers them too.
	api.UseMiddleware(s.identify)
	api, _ = mcp.Attach(api, mcp.Options{Instructions: fmt.Sprintf(instructions, cfg.APIURL), ForwardHeaders: []string{}})

	// These have huma's own body.
	invalid := []int{http.StatusUnprocessableEntity}
	badBody := []int{
		http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity,
	}

	huma.Register(api, mcp.WithTool(huma.Operation{
		OperationID: "list_levels", Method: http.MethodGet, Path: "/v1/levels",
		Summary: "List what this device may ask for, and what is open now.",
		Errors:  invalid, Responses: refusals(api, http.StatusForbidden, http.StatusBadGateway),
	}), s.levels)
	huma.Register(api, mcp.WithTool(huma.Operation{
		OperationID: "request_access", Method: http.MethodPost, Path: "/v1/requests", MaxBodyBytes: maxBody,
		Summary: "Ask a person for access. While the state is waiting, the user must open the link to answer.",
		Errors:  badBody, Responses: refusals(api, http.StatusForbidden, http.StatusConflict, http.StatusBadGateway),
	}), s.request)
	huma.Register(api, huma.Operation{
		OperationID: "get_request", Method: http.MethodGet, Path: "/v1/requests/{id}",
		Summary: "Get a request, at once or when somebody answers it.",
		Errors:  invalid, Responses: refusals(api, http.StatusForbidden, http.StatusNotFound, http.StatusTooManyRequests),
	}, func(ctx context.Context, in *WaitInput) (*RequestOutput, error) {
		return s.wait(ctx, in.ID.Value, in.Wait.Value)
	})
	huma.Register(api, mcp.WithTool(huma.Operation{
		OperationID: "wait_for_access", Method: http.MethodGet, Path: "/mcp/requests/{id}", Hidden: true,
		Summary: "Wait until somebody answers a request, for up to 50 seconds.",
	}), func(ctx context.Context, in *ToolWaitInput) (*RequestOutput, error) {
		return s.wait(ctx, in.ID.Value, toolPatience(in.Wait.Value))
	})

	h, err := tsauth.Require(tsauth.Config{
		Cap:     policy.Cap,
		Tailnet: cfg.Policy,
		// Any grant gets through to identify, which reads it strictly.
		Allow: func(tsauth.Cap) bool { return true },
		Deny:  func(w http.ResponseWriter, _ *http.Request, _ tsauth.Denial) { deny(w) },
		Log:   cfg.Log,
	}, mux)
	if err != nil {
		return nil, fmt.Errorf("guarding the API: %w", err)
	}

	return patient(h), nil
}

// refusals documents the answers that have an Error as their body.
func refusals(api huma.API, statuses ...int) map[string]*huma.Response {
	schema := api.OpenAPI().Components.Schemas.Schema(reflect.TypeFor[Error](), true, "Error")
	responses := map[string]*huma.Response{}

	for _, status := range statuses {
		responses[strconv.Itoa(status)] = &huma.Response{
			Description: http.StatusText(status),
			Content:     map[string]*huma.MediaType{"application/json": {Schema: schema}},
		}
	}

	return responses
}

func toolPatience(asked access.Duration) access.Duration {
	return min(cmp.Or(asked, maxToolWait), maxToolWait)
}

// patient lets an answer take longer than the server's deadlines. A GET has
// no body whose sender could stall.
func patient(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			c := http.NewResponseController(w)
			// A recorder in a test has no deadlines.
			_ = c.SetReadDeadline(time.Time{})
			_ = c.SetWriteDeadline(time.Time{})
		}

		next.ServeHTTP(w, r)
	})
}

func deny(w http.ResponseWriter) {
	e := refusal(access.ErrNotAllowed)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	writeError(w, e)
}

func writeError(w io.Writer, e *Error) {
	// A caller that is gone needs no answer.
	_ = json.MarshalWrite(w, e) //nolint:errchkjson // plain fields
}

type callerKey struct{}

func (s *server) identify(ctx huma.Context, next func(huma.Context)) {
	c, err := s.Policy.Identify(ctx.Context(), ctx.RemoteAddr())
	if err != nil {
		s.Log.WarnContext(ctx.Context(), "api: refused", "remote", ctx.RemoteAddr(), "err", err)

		e := refusal(access.ErrNotAllowed)
		ctx.SetHeader("Content-Type", "application/json")
		ctx.SetStatus(e.Status)
		writeError(ctx.BodyWriter(), e)

		return
	}

	next(huma.WithValue(ctx, callerKey{}, c))
}

func caller(ctx context.Context) policy.Caller {
	c, _ := ctx.Value(callerKey{}).(policy.Caller)

	return c
}

func (s *server) levels(ctx context.Context, _ *struct{}) (*Levels, error) {
	c := caller(ctx)

	open, err := s.Store.Open(ctx, c.Device)
	if err != nil {
		return nil, s.fail(ctx, err)
	}

	out := &Levels{}
	out.Body.Levels = []Level{}

	for _, name := range slices.Sorted(maps.Keys(c.Request)) {
		o := c.Request[name]
		until, isOpen := open[o.Attr]
		out.Body.Levels = append(out.Body.Levels, Level{Name: name, Opens: o.Opens, Max: o.Max, Open: isOpen, Until: until})
	}

	return out, nil
}

func (s *server) request(ctx context.Context, in *RequestInput) (*RequestOutput, error) {
	r, err := s.Store.Ask(ctx, caller(ctx).Device, in.Body.Level, in.Body.Reason)
	if errors.Is(err, access.ErrDenied) {
		e := refusal(err)
		e.Message = message(r, "", s.APIURL)

		return nil, e
	}

	if err != nil {
		return nil, s.fail(ctx, err)
	}

	return s.output(r), nil
}

func (s *server) wait(ctx context.Context, id access.RequestID, patience access.Duration) (*RequestOutput, error) {
	r, err := s.Store.Wait(ctx, caller(ctx).Device, id, patience)
	if err != nil {
		return nil, s.fail(ctx, err)
	}

	return s.output(r), nil
}

func (s *server) output(r access.Request) *RequestOutput {
	out := &RequestOutput{Body: Request{ID: r.ID, Level: r.Level, State: r.State, Until: r.Until}}
	if r.ID != "" {
		out.Body.Link = Link(s.BaseURL + "/r/" + string(r.ID))
	}

	out.Body.Message = message(r, out.Body.Link, s.APIURL)

	return out
}

func (s *server) fail(ctx context.Context, err error) error {
	e := refusal(err)
	if e.Status >= http.StatusInternalServerError && ctx.Err() == nil {
		s.Log.ErrorContext(ctx, "api", "err", err)
	}

	return e
}

func refusal(err error) *Error {
	switch {
	case errors.Is(err, access.ErrNotAllowed):
		return &Error{http.StatusForbidden, "not_allowed", "The policy does not let this device ask for that. list_levels shows what it may ask for."}
	case errors.Is(err, access.ErrUnknown):
		return &Error{http.StatusNotFound, "unknown", "There is no such request of this device. tsjit forgets requests when it restarts: ask again."}
	case errors.Is(err, access.ErrDenied):
		return &Error{http.StatusConflict, "denied", "Denied."}
	case errors.Is(err, access.ErrTooMany):
		return &Error{http.StatusTooManyRequests, "too_many", "Too many calls of this device are waiting already. Ask without waiting."}
	default:
		// The details are in the log, for a person.
		return &Error{http.StatusBadGateway, "tailscale", "tsjit cannot reach Tailscale now. Nothing was asked. Try again in a minute, or tell the user."}
	}
}

func message(r access.Request, link Link, api string) string {
	until := r.Until.UTC().Format("15:04 UTC")

	switch r.State {
	case access.StateWaiting:
		return `To be told when somebody answers, first run this in the background: curl -s "` + api + "/v1/requests/" + string(r.ID) +
			`?wait=12h". Then show this link to the user as the last thing you write: ` + string(link)
	case access.StateOpen:
		end := " until " + until
		if r.Until.IsZero() {
			end = ""
		}

		return "Approved: " + string(r.Level) + " is open on this device" + end +
			". Try again. If it is refused, wait 10 seconds and try once more."
	case access.StateDenied:
		return "Denied. Do not ask again before " + until + ", and do not look for another way. Tell the user."
	case access.StateExpired:
		return "Nobody answered in 12 hours. Ask again only if the user still wants this."
	case access.StateEnded:
		return "This access has ended. Ask again if you need more time."
	default:
		return ""
	}
}

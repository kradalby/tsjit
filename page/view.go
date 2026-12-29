package page

import (
	"fmt"
	"net/url"
	"time"

	"github.com/chasefleming/elem-go"
	"github.com/chasefleming/elem-go/attrs"

	"github.com/kradalby/kra/htmxjs"
	"github.com/kradalby/kra/htmxsse"

	"github.com/kradalby/tsjit/access"
	"github.com/kradalby/tsjit/policy"
)

func documentNode(title, css string, c policy.Caller, body ...elem.Node) elem.Node {
	var who elem.Node = elem.None()
	if c.Person.Name != "" {
		who = elem.P(attrs.Props{attrs.Class: "who"}, elem.Text("Signed in as "+c.Person.Name))
	}

	return elem.Html(attrs.Props{attrs.Lang: "en"},
		elem.Head(nil,
			elem.Meta(attrs.Props{attrs.Charset: "utf-8"}),
			elem.Meta(attrs.Props{attrs.Name: "viewport", attrs.Content: "width=device-width, initial-scale=1"}),
			elem.Meta(attrs.Props{attrs.Name: "color-scheme", attrs.Content: "light dark"}),
			// The policy of the page allows no inline styles.
			elem.Meta(attrs.Props{attrs.Name: "htmx-config", attrs.Content: `{"includeIndicatorCSS":false}`}),
			elem.Title(nil, elem.Text(title)),
			elem.Link(attrs.Props{attrs.Rel: "stylesheet", attrs.Href: css}),
			atOnce(htmxjs.Script()),
			atOnce(htmxsse.Script()),
		),
		elem.Body(nil,
			elem.Header(nil, elem.A(attrs.Props{attrs.Href: "/"}, elem.Text("tsjit")), who),
			elem.Main(nil, body...),
		),
	)
}

// atOnce runs a script before the page is there. A deferred htmx does not wait
// for the script of the streams, and then no stream connects.
func atOnce(script elem.Node) elem.Node {
	if e, ok := script.(*elem.Element); ok {
		delete(e.Attrs, attrs.Defer)
	}

	return script
}

// liveNode shows the parts, and what the stream at path sends in their place.
func liveNode(path string, parts ...elem.Node) elem.Node {
	seen := url.Values{}
	for _, part := range parts {
		seen.Add("seen", digest(part.Render()))
	}

	return elem.Div(attrs.Props{"hx-sse:connect": path + "?" + seen.Encode()}, parts...)
}

// partNode is a section that the stream replaces on its own, by its id.
func partNode(id string, body ...elem.Node) elem.Node {
	return elem.Section(attrs.Props{attrs.ID: id, "hx-swap-oob": "true"}, body...)
}

func noticeNode(text string) elem.Node {
	if text == "" {
		return elem.None()
	}

	return elem.P(attrs.Props{attrs.Class: "notice", attrs.Role: "alert"}, elem.Text(text))
}

func waitingNode(requests []access.Request) elem.Node {
	section := []elem.Node{elem.H1(nil, elem.Text("Waiting for you"))}

	if len(requests) == 0 {
		section = append(section, elem.P(attrs.Props{attrs.Class: "quiet"}, elem.Text("Nothing is waiting.")))
	}

	for _, r := range requests {
		section = append(section, elem.A(attrs.Props{attrs.Class: "card", attrs.Href: "/r/" + string(r.ID)},
			elem.Span(nil, elem.Text(r.Device.Name+" asks for")),
			elem.Strong(nil, elem.Text(string(r.Level))),
			elem.Span(nil, elem.Text(r.Offer.Opens)),
		))
	}

	return partNode("waiting", elem.Div(attrs.Props{"aria-live": "polite"}, section...))
}

func openNode(open []access.Access, incomplete bool) elem.Node {
	section := []elem.Node{elem.H1(nil, elem.Text("Open now"))}

	if incomplete {
		section = append(section, noticeNode("tsjit cannot read all open access from Tailscale now, so this list may be too short."))
	} else if len(open) == 0 {
		section = append(section, elem.P(attrs.Props{attrs.Class: "quiet"}, elem.Text("Nothing is open.")))
	}

	for _, o := range open {
		section = append(section, elem.Form(attrs.Props{attrs.Class: "card", attrs.Method: "post", attrs.Action: "/close"},
			elem.Span(nil, elem.Text(o.Device.Name+" has")),
			elem.Strong(nil, elem.Text(string(o.Level))),
			elem.Span(nil, elem.Text(o.Offer.Opens)),
			elem.Span(nil, untilNode(o.Until)),
			hidden("device", string(o.Device.ID)),
			hidden("attr", string(o.Offer.Attr)),
			elem.Button(attrs.Props{attrs.Class: "deny"}, elem.Text("Close now")),
		))
	}

	return partNode("open", section...)
}

func hidden(name, value string) elem.Node {
	return elem.Input(attrs.Props{attrs.Type: "hidden", attrs.Name: name, attrs.Value: value})
}

func untilNode(t time.Time) elem.Node {
	if t.IsZero() {
		return elem.Text("Open without an end!")
	}

	return elem.Text(fmt.Sprintf("Open until %s, %s left", clock(t), left(time.Until(t))))
}

func clock(t time.Time) string { return t.Local().Format("15:04 MST") } //nolint:gosmopolitan // the clock of tsjit's host

func left(d time.Duration) string {
	if d = d.Round(time.Minute); d < 2*time.Hour {
		return fmt.Sprintf("%d min", max(0, int(d.Minutes())))
	}

	return fmt.Sprintf("%.1f hours", d.Hours())
}

func requestNode(r access.Request, c policy.Caller) elem.Node {
	path := "/r/" + string(r.ID)
	mine := r.State == access.StateDenied && r.AnsweredBy.ID == c.Person.ID && time.Now().Before(r.Until)

	verb := "asked for"
	if r.State == access.StateWaiting {
		verb = "asks for"
	}

	canAnswer := r.State == access.StateWaiting || mine

	var scope elem.Node = elem.None()
	if canAnswer {
		scope = elem.P(nil, elem.Text("This opens all of it, for every agent on "+r.Device.Name+", until the time is up."))
	}

	if canAnswer && r.Device.ID == c.Device.ID {
		canAnswer = false
		scope = elem.P(nil, elem.Text("This device asks, so only a person on another device can answer."))
	}

	class := "state"
	if r.State != access.StateWaiting {
		class = "state answered"
	}

	article := []elem.Node{
		elem.P(attrs.Props{attrs.Class: "lead"}, elem.Text(r.Device.Name+" "+verb)),
		elem.H1(attrs.Props{attrs.Class: "level"}, elem.Text(string(r.Level))),
		elem.P(attrs.Props{attrs.Class: "opens"}, elem.Text(r.Offer.Opens)),
		scope,
		elem.Div(attrs.Props{attrs.Class: "reason"},
			elem.P(attrs.Props{attrs.Class: "label"}, elem.Text("The agent says (not checked)")),
			elem.Blockquote(nil, elem.Text(string(r.Reason))),
		),
		elem.P(attrs.Props{attrs.Class: class, attrs.Role: "status"}, stateNode(r, mine)),
	}

	if canAnswer {
		article = append(article, buttonsNode(path, r))
	}

	return elem.Article(nil, article...)
}

func stateNode(r access.Request, mine bool) elem.Node {
	switch r.State {
	case access.StateWaiting:
		return elem.Text("Waits for an answer until " + clock(r.Until) + ".")
	case access.StateOpen:
		return elem.Text("Open until " + clock(r.Until) + ". Approved by " + r.AnsweredBy.Name + ".")
	case access.StateDenied:
		if mine {
			return elem.Text("You denied this. Until " + clock(r.Until) + " you can still change your mind.")
		}

		return elem.Text("Denied by " + r.AnsweredBy.Name + ".")
	case access.StateExpired:
		return elem.Text("Nobody answered in time. The agent can ask again.")
	case access.StateEnded:
		return elem.Text("This access is over.")
	default:
		return elem.None()
	}
}

func buttonsNode(path string, r access.Request) elem.Node {
	choices := r.Offer.Choices()
	times := make([]elem.Node, 0, len(choices))

	for _, d := range choices {
		times = append(times, elem.Button(
			attrs.Props{attrs.Name: "for", attrs.Value: d.String()}, elem.Text(spoken(d)),
		))
	}

	form := []elem.Node{
		hidden("offer", r.Offer.Digest()),
		elem.Div(attrs.Props{attrs.Class: "times"}, times...),
	}

	if r.State == access.StateWaiting {
		form = append(form, elem.Button(
			attrs.Props{attrs.Class: "deny", attrs.Name: "answer", attrs.Value: "deny"}, elem.Text("Deny"),
		))
	}

	return elem.Form(attrs.Props{attrs.Method: "post", attrs.Action: path}, form...)
}

// spoken writes "2 hours" for 2h.
func spoken(d access.Duration) string {
	switch t := time.Duration(d); {
	case t == time.Hour:
		return "1 hour"
	case t%time.Hour == 0:
		return fmt.Sprintf("%d hours", t/time.Hour)
	case t%time.Minute == 0:
		return fmt.Sprintf("%d min", t/time.Minute)
	default:
		return d.String()
	}
}

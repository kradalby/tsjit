import json
import re
import shlex

CAP = "kradalby.no/cap/tsjit"
OFFER = {"attr": "custom:jitDeploy", "opens": "Root on web", "max": "2h"}
ASK = json.dumps({"level": "deploy", "reason": "Deploy the page"})


def set_policy(request=True, approve=True):
    # The agent holds an approve grant too: a tagged device must not use it.
    asker = [{"request": {"deploy": OFFER}}] if request else []
    answer = {"app": {CAP: [{"approve": ["deploy"]}]}} if approve else {}
    policy = {
        "tagOwners": {"tag:dev": [], "tag:tsjit": []},
        "grants": [
            {
                "src": ["tag:dev"],
                "dst": ["tag:tsjit"],
                "ip": ["tcp:8443"],
                "app": {CAP: [*asker, {"approve": ["deploy"]}]},
            },
            {"src": ["alice@"], "dst": ["tag:tsjit"], "ip": ["tcp:80"], **answer},
        ],
    }
    person.succeed(f"echo {shlex.quote(json.dumps(policy))} >/tmp/policy.json")
    person.succeed("headscale policy set /tmp/policy.json")


def call(machine, url, *args):
    """Returns the status and the body."""
    command = ["curl", "-s", "--max-time", "20", "-w", "\\n%{http_code}", *args, url]
    body, status = machine.succeed(shlex.join(command)).rsplit("\n", 1)
    return int(status), body


def expect(want, got):
    if got[0] != want:
        raise Exception(f"want {want}, got {got}")
    return got[1]


def ask():
    return call(agent, f"{api}/v1/requests", "--json", ASK)


def attributes():
    """The attributes that the fake Tailscale has for the agent's device."""
    path = f"/api/v2/device/{device}/attributes"
    return json.loads(person.succeed(f"curl -fsS http://localhost:8080{path}"))


start_all()
person.wait_for_unit("headscale.service")
person.wait_for_unit("fake-tailscale.service")

alice = person.succeed("hs-authkey alice").strip()
set_policy()
person.succeed(
    f"tailscale up --timeout=60s --login-server http://person --auth-key {alice}"
)
key = person.succeed("hs-authkey tag:dev").strip()
agent.succeed(
    f"tailscale up --timeout=60s --login-server http://person --auth-key {key}"
)

key = person.succeed("hs-authkey tag:tsjit --reusable=false").strip()
server.succeed(
    "umask 077; echo s3cret >/root/secret",
    "umask 077; echo http://person:8080/discord >/root/webhook",
    f"umask 077; echo {key} >/root/tskey",
    "systemctl start tsjit",
)

address = agent.wait_until_succeeds("tailscale ip -4 tsjit", timeout=90).strip()
page, api = f"http://{address}", f"http://{address}:8443"
agent.wait_until_succeeds(f"curl -fsS {api}/v1/levels", timeout=90)
person.wait_until_succeeds(f"curl -fsS {page}/", timeout=90)
device = json.loads(agent.succeed("tailscale status --json"))["Self"]["ID"]

with subtest("each port is for its own callers"):
    agent.fail(f"curl -s --max-time 3 {page}/")
    person.fail(f"curl -s --max-time 3 {api}/v1/levels")

with subtest("the agent sees what the policy offers"):
    levels = json.loads(expect(200, call(agent, f"{api}/v1/levels")))["levels"]
    want = {"name": "deploy", "opens": "Root on web", "max": "2h", "open": False}
    if levels != [want]:
        raise Exception(f"levels: {levels}")

with subtest("ask, wait, approve"):
    request = json.loads(expect(200, ask()))
    if request["state"] != "waiting":
        raise Exception(f"request: {request}")
    path = f"/r/{request['id']}"
    person.wait_until_succeeds(
        "journalctl -u fake-tailscale | grep 'asks for deploy'", timeout=20
    )

    # As an agent waits in the background: one call that ends with the answer.
    url = f"{api}/v1/requests/{request['id']}?wait=12h"
    agent.succeed(f"curl -s '{url}' >/tmp/answer 2>/dev/null &")
    body = expect(200, call(person, page + path))
    if "Deploy the page" not in body or "30 min" not in body:
        raise Exception(body)
    # As an open page does: it hears of the answer without asking again.
    person.succeed(f"curl -sN --max-time 60 {page}{path}/events >/tmp/events 2>&1 &")
    person.wait_until_succeeds("grep 'asks for' /tmp/events", timeout=20)
    # The form says which offer the person saw.
    offer = re.findall('name="offer"[^>]*value="([^"]+)"', body)[0]
    expect(303, call(person, page + path, "-d", "for=30m", "-d", f"offer={offer}"))
    person.wait_until_succeeds("grep 'Approved by alice' /tmp/events", timeout=20)
    agent.wait_until_succeeds("grep '\"state\":\"open\"' /tmp/answer", timeout=20)

    got = attributes()
    if got["attributes"].get("custom:jitDeploy") is not True:
        raise Exception(f"attributes: {got}")
    if "custom:jitDeploy" not in got["expiries"]:
        raise Exception(f"no end: {got}")

with subtest("a restart forgets requests, but not access"):
    server.succeed("systemctl restart tsjit")
    agent.wait_until_succeeds(f"curl -fsS {api}/v1/levels", timeout=90)
    person.wait_until_succeeds(f"curl -fsS {page}/ | grep 'Close now'", timeout=90)
    expect(404, call(agent, f"{api}/v1/requests/{request['id']}"))
    if json.loads(expect(200, ask()))["state"] != "open":
        raise Exception("asked again for access that is open")

with subtest("close"):
    form = ("-d", f"device={device}", "-d", "attr=custom:jitDeploy")
    expect(303, call(person, f"{page}/close", *form))
    if "custom:jitDeploy" in attributes()["attributes"]:
        raise Exception("still open")

with subtest("a stop lets an answer finish that Tailscale has"):
    request = json.loads(expect(200, ask()))
    path = f"/r/{request['id']}"
    body = expect(200, call(person, page + path))
    offer = re.findall('name="offer"[^>]*value="([^"]+)"', body)[0]
    person.succeed("systemctl kill -s STOP fake-tailscale")
    person.succeed(
        f"curl -s -d for=30m -d offer={offer} {page}{path} >/dev/null 2>&1 &"
    )
    # The approval has reached Tailscale, which has not read it yet.
    person.wait_until_succeeds(
        "ss -Htn state established 'sport = :8080' | awk '$1 > 0' | grep .", timeout=20
    )
    # Longer than the web server waits for its connections.
    server.succeed("systemctl stop --no-block tsjit; sleep 8")
    person.succeed("systemctl kill -s CONT fake-tailscale")
    # A unit that is still stopping is not active either.
    server.wait_until_succeeds(
        "systemctl show -P ActiveState tsjit | grep -x inactive", timeout=60
    )
    server.succeed(
        f"journalctl -u tsjit | grep 'answer=approve request={request['id']}'"
    )

    server.succeed("systemctl start tsjit")
    person.wait_until_succeeds(f"curl -fsS {page}/ | grep 'Close now'", timeout=90)
    expect(303, call(person, f"{page}/close", *form))

with subtest("a tagged device cannot approve"):
    request = json.loads(expect(200, ask()))
    path = f"/r/{request['id']}"
    policy = person.succeed("cat /tmp/policy.json").replace("tcp:8443", "tcp:*")
    person.succeed(f"echo {shlex.quote(policy)} >/tmp/open.json")
    person.succeed("headscale policy set /tmp/open.json")
    agent.wait_until_succeeds(f"curl -s --max-time 3 {page}/", timeout=60)
    expect(403, call(agent, page + path))
    expect(403, call(agent, page + path, "-d", "for=30m"))

with subtest("a right that the policy takes away is gone at the tap"):
    set_policy(request=False)
    # The new policy takes a moment to reach the server.
    agent.wait_until_succeeds(
        f"curl -s {api}/v1/levels | grep '\"levels\":\\[\\]'", timeout=60
    )
    person.wait_until_succeeds(
        f"curl -s -d for=30m -d offer={offer} {page}{path} | grep 'no longer allows'", timeout=60
    )
    set_policy(approve=False)
    person.wait_until_succeeds(
        f"curl -s -o /dev/null -w '%{{http_code}}' {page}{path} | grep 403", timeout=60
    )
    if "custom:jitDeploy" in attributes()["attributes"]:
        raise Exception("opened without a right")

with subtest("nothing secret is in the log"):
    journal = server.succeed("journalctl -u tsjit")
    for secret in ("Deploy the page", "s3cret", "/discord"):
        if secret in journal:
            raise Exception(f"{secret} is in the log")
    if not re.search("access answered.*answer=approve.*person=alice", journal):
        raise Exception("the answer is not in the log")

# tsjit

Just-in-time access for a tailnet. A device asks for more access, a person
approves it on their phone, and Tailscale takes it away again on time.

tsjit is generic. It opens anything that a Tailscale grant can open: SSH, a
port, a secret, a service. It does not know what a level opens, and what it
opens does not know tsjit.

1. An agent asks tsjit for a level, such as `deploy`, and shows the link it gets.
2. A person opens the link and picks a time.
3. tsjit sets a posture attribute on the asking device, such as
   `custom:jitDeploy`, with an end time.
4. The grant whose `srcPosture` needs that attribute now applies.
5. At the end time Tailscale removes the attribute, also if tsjit is down.

Custom posture attributes need a Tailscale plan that has them. Without one,
Tailscale answers `feature not available on current billing plan`, and the page
shows that.

## The policy is the configuration

```hujson
"postures": {
  // Do not add "onFailure": every device without an approval would show it.
  "posture:jit-deploy": {
    "assertions": ["custom:jitDeploy == true"],
  },
},

"grants": [
  // Who may ask, and for what.
  {
    "src": ["tag:dev"],
    "dst": ["tag:tsjit"],
    "ip":  ["tcp:8443"],
    "app": {
      "kradalby.no/cap/tsjit": [{
        "request": {
          "deploy": {
            "attr":  "custom:jitDeploy",
            "opens": "Root on web",
            "max":   "2h",
          },
        },
      }],
    },
  },
  // Who may approve and close.
  {
    "src": ["group:ops"],
    "dst": ["tag:tsjit"],
    "ip":  ["tcp:443"],
    "app": {
      "kradalby.no/cap/tsjit": [{"approve": ["deploy"]}],
    },
  },
  // What the approval opens.
  {
    "src":        ["tag:dev"],
    "srcPosture": ["posture:jit-deploy"],
    "dst":        ["web"],
    "ip":         ["tcp:22"],
  },
],
```

- `attr` is `custom:jit` and then 1 to 40 letters or digits. tsjit touches no
  other attribute.
- A level is a name of at most 32 characters: `a-z`, `0-9` and `-`, first a
  letter.
- `max` is from a minute to 12 hours.
- Two levels of one device cannot share an attribute.
- A value that tsjit does not fully understand refuses that caller everything.
- A tagged device never approves, whatever its grant says. The device that asks
  cannot answer either.

## For agents

The API is on port 8443, with MCP at `/mcp` and OpenAPI at `/openapi.json`. The
MCP server tells every client how to ask, when to show the link, and to wait.

| Call                             | MCP tool          | Does                                               |
| -------------------------------- | ----------------- | -------------------------------------------------- |
| `GET /v1/levels`                 | `list_levels`     | what this device may ask for, and what is open now |
| `POST /v1/requests`              | `request_access`  | asks, returns the state, and a link if it waits    |
| `GET /v1/requests/{id}?wait=12h` | `wait_for_access` | the state, at once or when somebody answers        |

The tool waits 50 seconds at most, and then the agent calls it again.

```console
$ claude mcp add --transport http tsjit https://tsjit.example.ts.net:8443/mcp
$ curl -s https://tsjit.example.ts.net:8443/v1/requests --json '{"level": "deploy", "reason": "Deploy the new page"}'
```

- One request per device and level waits at a time. It waits 12 hours.
- The first answer counts. A denial blocks the device from asking for that level
  for an hour, and only the person who denied can still approve in that hour.
- Requests live in memory. After a restart an agent asks again. Open access is
  read from Tailscale, so it survives.

## Good to know

- Access is for the device. Every agent on it gets it.
- When the policy drops an offer, what is open under it stays open until its end
  time. The page still lists it for who may approve that level, until tsjit
  restarts: then nothing says which level it was. To close it after that, remove
  the attribute in the Tailscale admin console.
- Tailscale removes an attribute within a few minutes after its end time.
- The reason comes from an agent and is not checked. It goes to Tailscale's
  audit log after the approver's name, cut at 200 characters, but not to Discord
  or tsjit's log.
- Who has root on tsjit's host can open every level, and so can who holds its
  OAuth client.

## Running it

`nixosModules.default` has `services.tsjit`. The OAuth client needs the scope
`devices:posture_attributes` and nothing else. The Discord webhook is required.
All settings are in `config/config.go`.

The auth key is only for the first login, so make it single-use. After that the
node's key is in `/var/lib/tsjit`. Without that directory, tsjit needs a new auth
key.

`/metrics` and `/debug` are on the tailnet, behind the grant
`kradalby.no/cap/ops` of [kra/web](https://github.com/kradalby/kra/tree/main/web).

To see the page with made-up requests, without a tailnet:

```console
$ go run ./cmd/tsjit-fake demo
```

## Todo

- Test the whole chain in the VM test: ask, approve, the attribute is set, the
  grant opens, the time runs out, the grant closes. Headscale cannot do that yet:
  it has no `postures` or `srcPosture` in the policy, and its API reads device
  attributes but does not set them. See juanfont/headscale#2458, which was closed
  as not planned. Until then `tailscaletest/` stands in for Tailscale's API, and
  only a live tailnet proves the last steps.

## License

EUPL-1.2, see [LICENSE](LICENSE).

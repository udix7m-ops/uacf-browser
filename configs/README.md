# UACF MCP config snippets

One example per agent. Copy the relevant block into that agent's own
config file, replace the placeholders, and keep real tokens out of git.
Paths in the snippets use **forward slashes** (valid on Windows for
Python and JSON/TOML/YAML alike — no escaping traps).

| Agent | Your config file | Snippet | Provisioned ID (watcher default) |
|---|---|---|---|
| Hermes (per profile) | `<profile>/config.yaml` | `hermes.example.yaml` | `hermes-a` |
| Claude Code | `~/.claude.json` | `claude.example.json` | `claude` |
| Codex | `~/.codex/config.toml` | `codex.example.toml` | `codex` |
| Cursor | `~/.cursor/mcp.json` | `cursor.example.json` | `cursor` |
| Antigravity | `~/.gemini/config/mcp_config.json` | `antigravity.example.json` | `antigravity` |

Provision first (repo root, token printed once — see `README.md`):

```powershell
py -3 -m broker.admin provision hermes-a --type agent
py -3 -m broker.admin provision marcus   --type human
py -3 -m broker.admin list
py -3 -m broker.admin rotate hermes-a
py -3 -m broker.admin revoke hermes-a
```

Placeholders in every snippet:

- `REPLACE_WITH_REPO_ROOT` — absolute path to this repo checkout with
  forward slashes (the MCP server is
  `REPLACE_WITH_REPO_ROOT/broker/mcp_server.py`, launched with `py -3`
  on Windows; adjust if your Python launcher differs).
- `REPLACE_WITH_WINDOWS_USER` — in `UACF_BROKER_DB`, so it points at
  the canonical DB `C:/Users/<you>/Documents/UACF/uacf-broker.sqlite3`
  (data root `~/Documents/UACF`). Keep this key: broker autostart
  honours it, and a mismatch with the DB you provisioned into means
  invalid-token failures.
- `REPLACE_WITH_PER_AGENT_TOKEN` — that agent/profile's own broker
  token. Prefer your client's environment-variable/secret reference
  (e.g. `${UACF_AGENT_TOKEN}` where the client expands it) over pasting
  the literal token into a file. One token per agent/profile, never
  shared, never committed.
- `UACF_BROKER_URL` — `http://127.0.0.1:8765` unless you moved the
  broker. **The MCP server reads the URL, not `UACF_BROKER_PORT`**
  (the port variable is only the REST adapter's listen port). Loopback
  only; see `docs/SECURITY.md`.

Broker autostart: if no healthy broker answers at `UACF_BROKER_URL`
(loopback only), the MCP server spawns one detached, honouring
`UACF_BROKER_DB`, with `UACF_AGENT_TOKEN` and `UACF_AUTO_APPROVE`
stripped from its environment. `UACF_BROKER_AUTOSTART=0` in the snippet
env disables that. Extension 0.10.0 / broker 0.4 — reload/restart both
after updating.

Hermes note: the snippet goes in **each profile's** `config.yaml` with
that profile's own token. For future profiles, put it in your profile
template — the watcher routes direct browser launches, it does not
write MCP config into new profiles.

After installing, verify per agent: tool list loads, one `uacf_open`
lands in that agent's own group, a human tab is refused, and a
claim/risky action waits for human approval (auto-approve is OFF by
default; `UACF_AUTO_APPROVE=1` is a deliberate, dangerous opt-in).
No CDP fallback, ever — see `docs/SECURITY.md`.

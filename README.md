# UACF Browser

Universal Agent Control Fabric — one broker, one browser extension, and an
MCP server so several local agents (Hermes, Claude Code, Codex, Cursor,
Antigravity) can each drive **only their own assigned tabs** in one shared
browser, under human authority.

**Versions:** extension **0.10.0** (`extension/manifest.json`), broker
**0.4** (REST `UACF/0.4`, MCP `serverInfo` 0.4.x). After updating,
reload the unpacked extension and restart the broker/MCP servers — a
stale extension against a new broker (or vice versa) is a classic
"nothing works" cause.

## Canonical data root — one place for all state

Everything stateful lives under **`~/Documents/UACF`**
(`%USERPROFILE%\Documents\UACF` on Windows) by default:

| Item | Default path |
|---|---|
| Broker DB | `~/Documents/UACF/uacf-broker.sqlite3` |
| Watcher token | `~/Documents/UACF/token.uacf-watcher.local.json` |
| Watcher log / heartbeat | `~/Documents/UACF/logs/watcher.log.jsonl`, `~/Documents/UACF/watcher.heartbeat.json` |

The broker REST adapter, `broker.admin`, the native host (via
`native-host/uacf-native-host.bat`), the watcher and its installer all
default to that root. **If you override it anywhere, override it
everywhere with the same value** — provisioning into one DB while the
broker reads another is the most common install failure ("invalid
token" / `agent_not_found`).

Environment overrides (exact PowerShell syntax; set in the same session
that launches the process — environment variables are per-process):

```powershell
# Only set these to OVERRIDE the defaults above:
$env:UACF_BROKER_DB   = "$env:USERPROFILE\Documents\UACF\uacf-broker.sqlite3"
$env:UACF_DATA_ROOT   = "$env:USERPROFILE\Documents\UACF"   # watcher + installer
$env:UACF_BROKER_URL  = "http://127.0.0.1:8765"             # MCP server + watcher
$env:UACF_BROKER_PORT = "8765"                              # REST adapter listen port ONLY
Remove-Item Env:UACF_AUTO_APPROVE -ErrorAction SilentlyContinue  # keep auto-approve OFF
```

Note the split: **the MCP server reads `UACF_BROKER_URL`, not
`UACF_BROKER_PORT`.** `UACF_BROKER_PORT` is only the REST adapter's
listen port (and the watcher/installer port). To move the broker off
8765 you must change the URL in every agent's MCP config *and* the
watcher, not just the port. The watcher refuses to start if
`UACF_BROKER_URL` is not a loopback `http` URL — its token is never
sent off-loopback.

## How it fits together

| Piece | Path | Role |
|---|---|---|
| Broker | `broker/` | Local authority. Principals, scopes, workspaces, claims, approvals, audit. REST on `127.0.0.1:8765` by default. |
| MCP server | `broker/mcp_server.py` | Stdio MCP front-end each agent launches; talks to the broker with that agent's own token. Auto-starts the broker if it is down (see below). |
| Extension | `extension/` | Chrome MV3 companion (0.10.0). Owns tab groups; executes broker commands inside assigned tabs only. |
| Native host | `native-host/` | Chrome native-messaging bridge between extension and broker DB, launched via `uacf-native-host.bat`. |
| Watcher | `watcher/` | Windows PowerShell. Attributes direct agent browser launches and posts a launch *intent* to the broker. Log-only when there is no URL. |

## Security posture (summary — full text in `docs/SECURITY.md`)

- **Default-deny.** Human tabs and unassigned tabs are not controllable.
  An agent gets a tab only through a broker workspace/claim — with one
  bounded exception, next bullet.
- **Intent auto-assign is the one exception to claim approval.** When
  the watcher attributes a direct agent browser launch to a provisioned
  agent and posts an intent, the first newly-seen *unassigned* tab whose
  URL exactly matches that short-lived pending intent is auto-assigned
  to that agent's workspace with no human click. Only the watcher
  principal (`uacf-watcher`, scope `intent`) may register intents
  naming an agent — agent tokens cannot register intents for themselves
  or anyone else, so an agent cannot self-assign this way.
  ⚠️ **Same-URL race:** matching is by exact URL only. If *you* open
  the same URL in the same short window, your tab can be the one
  auto-assigned to the agent. Don't open the identical URL while an
  agent launch is landing; if it happens, take over / revoke the
  workspace (the match is in the audit log as `intent_matched`).
- **Auto-approve is OFF by default.** Claim approval requires the human,
  unless the operator explicitly opts in with `UACF_AUTO_APPROVE=1` in
  the broker's environment. That opt-in means any holder of a valid agent
  token can get tabs without a human click — treat it as a deliberate
  weakening, never a default. Do not set it on a shared machine. (The
  MCP broker-autostart strips it — see below — so it can only be set on
  a broker you start yourself, deliberately.)
- **Direct workspace creation is gated.** Creating a workspace directly
  over existing tabs (bypassing the claim flow) requires auto-approve /
  the broker approval path; an ordinary agent token cannot silently
  seize existing tabs.
- ⚠️ **`open_workspace` inherits your logged-in sessions.** A fresh
  agent tab opens in *your* Chrome profile, with your cookies and
  logged-in accounts. Workspace isolation is tab assignment, **not**
  identity or profile isolation: inside its assigned tab the agent acts
  on sites as you. Risky-action approval still gates classified actions,
  but do not treat an agent tab as a sandbox — log out of, or keep out
  of this profile, accounts an agent must never touch.
- **Risky actions need human approval.** A risky action (pay/delete/send/
  password) is not executed: it becomes a pending request in the side
  panel showing the agent, element label, tab and fingerprint. Approve
  once or deny there (or via the human REST routes); approval is one-use,
  bound to that element/category/params, expires in 2 minutes, and the
  agent must retry the identical action. Denial blocks re-asking the
  same action for 2 minutes. Approval is not a blanket grant.
- **One token per agent/profile, least scope.** The watcher token carries
  only the `intent` scope. Agent tokens carry browser scope for their own
  workspaces only. Never share a token between agents, never commit one.
- **No CDP fallback.** Agents must not fall back to launching Chrome with
  `--remote-debugging-port` or driving it over raw CDP when UACF denies
  or is unavailable. The extension's `debugger` permission is used only
  *inside a tab already assigned to that agent*, under broker authority —
  that is not a CDP back door and must not be repurposed as one.

## Provisioning (exact commands)

Run from the repo root. `broker.admin` uses `UACF_BROKER_DB` if set,
else the canonical `~/Documents/UACF/uacf-broker.sqlite3` — make sure
that is the DB your broker actually reads. Each `provision`/`rotate`
prints the token **once**; put it straight into that agent's MCP config
env (`UACF_AGENT_TOKEN`) / secret store. The human token is for
approvals — never put it in an agent config.

```powershell
py -3 -m broker.admin provision hermes-a   --type agent
py -3 -m broker.admin provision claude     --type agent
py -3 -m broker.admin provision codex      --type agent
py -3 -m broker.admin provision cursor     --type agent
py -3 -m broker.admin provision antigravity --type agent
py -3 -m broker.admin provision marcus     --type human
py -3 -m broker.admin list
py -3 -m broker.admin rotate hermes-a   # new token printed once; old one dies immediately
py -3 -m broker.admin revoke hermes-a   # token blocked (a later rotate re-issues + re-enables)
```

These IDs are not arbitrary: they must match the watcher's default
agent map (`hermes.exe`→`hermes-a`, `claude.exe`→`claude`,
`codex.exe`→`codex`, `cursor.exe`→`cursor`,
`antigravity.exe`→`antigravity`). If you rename an ID in
`watcher/config.json` `agentMap`, provision that exact renamed ID or
intents fail permanently (`agent_not_found`, logged loudly by the
watcher). Provision one ID **per Hermes profile** if profiles must be
separate principals, and map accordingly. The `uacf-watcher` principal
is created by the watcher installer (step 5) — you do not provision it
by hand unless you are also writing its token file yourself.

After `rotate`, update that agent's config and restart its MCP server;
the old token stops working immediately.

## Install (Windows target; see `INSTALL-MCP.txt` for per-agent MCP setup)

1. **Provision** the principals above.
2. **Broker.** Either start it yourself from the repo root —
   `py -3 -m broker.rest_adapter` (canonical DB by default;
   `$env:UACF_BROKER_PORT` only if you need a non-default port, and
   then update every `UACF_BROKER_URL` to match) — **or** let the MCP
   server auto-start it: on launch it health-checks
   `UACF_BROKER_URL`; if nothing healthy answers and the URL is
   loopback, it spawns `broker.rest_adapter` detached (port taken from
   the URL), health-polls until up, and the broker outlives that MCP
   session. The autostarted broker's environment is **stripped of
   `UACF_AGENT_TOKEN` and `UACF_AUTO_APPROVE`** — an agent config can
   neither leak its token into the broker nor silently enable
   auto-approve — while `UACF_BROKER_DB` from the snippet is honoured,
   which is why every snippet in `configs/` carries it. Set
   `$env:UACF_BROKER_AUTOSTART = "0"` in the MCP env to disable
   autostart. If a broker is *already* running, autostart does nothing
   and that broker's DB/env win.
3. **Extension (unpacked).** In Chrome: `chrome://extensions` → enable
   Developer mode → *Load unpacked* → select this repo's `extension/`
   folder. Note the extension ID Chrome assigns (the manifest `key`
   pins it across reloads of the same folder).
4. **Native host.** Copy `native-host/com.udit.uacf.json.template` to
   `native-host/com.udit.uacf.json`, replacing
   `REPLACE_WITH_UACF_EXTENSION_ID` with the ID from step 3 and
   `REPLACE_WITH_ABSOLUTE_PATH_TO_NATIVE_HOST` with the absolute path
   of this repo's `native-host` folder, so `path` ends in
   `uacf-native-host.bat` (forward slashes are fine in the JSON, e.g.
   `C:/Users/you/uacf-browser/native-host/uacf-native-host.bat`). The
   `.bat` sets `UACF_BROKER_DB` to the canonical DB if unset, then runs
   `py -3 uacf_native_host.py` — the `py` launcher must be on PATH.
   Register the manifest (per-user, exact PowerShell):

   ```powershell
   New-Item -Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.udit.uacf' -Force | Out-Null
   Set-ItemProperty -Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.udit.uacf' -Name '(Default)' -Value 'C:\path\to\uacf-browser\native-host\com.udit.uacf.json'
   Get-ItemProperty -Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.udit.uacf'
   ```

   Brave: `HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.udit.uacf`;
   Edge: `HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.udit.uacf`
   (other Chromium browsers: the corresponding vendor key). Restart
   the browser after registering.
5. **Watcher (optional, recommended).**
   `powershell -ExecutionPolicy Bypass -File watcher\install-watcher.ps1`
   Defaults to the canonical data root `~/Documents/UACF`; registers
   the `uacf-watcher` principal (scope `intent` only) in the canonical
   DB, creates the token file there ACL'd to your user SID *before*
   writing the token into it, creates the `UACF Watcher` scheduled
   task, and verifies broker `/health` (`ok` + UACF `service`) if
   reachable. Optional tuning: `watcher/config.json`
   (`port`, `dataRoot`, `agentMap`, `pollSeconds` — types/ranges are
   validated; bad config fails loudly).
6. **Per-agent MCP.** Copy the matching snippet from `configs/` into each
   agent's own config, with that agent's own token supplied via
   environment/secret store — see `configs/README.md` and
   `INSTALL-MCP.txt`. Verify the tool list loads and one `uacf_open`
   call lands in that agent's own tab group, and that a human tab is
   refused.

## Proof status — read before trusting

- **Physical Windows proof: NOT RUN.** The watcher/installer PowerShell,
  the `uacf-native-host.bat` launcher and the full Windows path
  (scheduled task, native-messaging registry, extension in a real
  Chrome profile) have not been executed on a real Windows machine as
  part of this change. Virtual/Linux checks do not substitute for that.
- Claims in this repo are only as strong as the test evidence recorded
  alongside them; "implemented" does not mean "proven on Windows".

## License

**No LICENSE file exists yet — that is an owner decision still to be
made.** Until one is added, default copyright applies: do not assume
permission to copy, modify, or redistribute this code.

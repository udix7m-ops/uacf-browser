# UACF Browser — Security Model

This document states what UACF is supposed to guarantee, what it
deliberately does not, and how to install/uninstall it without lying to
yourself. Where behaviour is not yet proven on real Windows, it says so.

Versions: extension **0.10.0**, broker **0.4**. Canonical data root:
**`~/Documents/UACF`** (`%USERPROFILE%\Documents\UACF`) — broker DB
`uacf-broker.sqlite3`, watcher token
`token.uacf-watcher.local.json`, watcher log/heartbeat all live there
by default in every component (REST adapter, `broker.admin`, native
host via `uacf-native-host.bat`, watcher, installer). Overriding the
root/DB in one component but not the others splits state and breaks
auth; override everywhere with the same value or not at all. Exact
PowerShell override syntax is in `README.md` ("Canonical data root").
The MCP server reads `UACF_BROKER_URL` (not `UACF_BROKER_PORT`, which
is only the REST adapter's listen port).

## Principles

1. **Default-deny.** A tab is controllable by an agent only if the broker
   assigned it to that agent's workspace. Human tabs, unassigned tabs,
   and other agents' tabs are refused. There is no "probably fine"
   fallback path. The single bounded exception is watcher-intent
   auto-assign (principle 6).
2. **Human authority.** Claims and risky actions wait for the human.
   Automation may *request*; it may not self-approve.
3. **Least-scope tokens.** Every principal (each agent/profile, the
   watcher, the human) has its own token with only the scopes it needs.
   The watcher token has exactly one scope: `intent`.
4. **Loopback only.** The broker binds `127.0.0.1`. It is not a network
   service; do not port-forward it, tunnel it, or bind it to `0.0.0.0`.
   Anything that can reach the broker port still needs a valid token,
   but loopback is part of the boundary — keep it.
5. **Tab assignment is not identity isolation.** `open_workspace`
   creates a fresh tab in the human's own Chrome profile: it inherits
   cookies and logged-in sessions, so inside its assigned tab an agent
   acts on sites *as the human*. Risky-action approval gates classified
   actions, but an agent tab is not a sandbox. Keep accounts an agent
   must never touch logged out of, or out of, this profile.
6. **Intent auto-assign exception (bounded).** Only the watcher
   principal (`uacf-watcher`, scope `intent`) may register launch
   intents naming an agent; agent tokens cannot register intents at
   all (watcher-only intents), so no agent can self-assign. When a
   pending intent exists, the first newly-seen *unassigned* tab whose
   URL exactly matches the intent's normalized URL is auto-assigned to
   that provisioned agent's workspace **without human claim approval**.
   This is deliberate — it is how a direct agent browser launch lands
   in the agent's group — and it is bounded by watcher attribution,
   a provisioned agent ID, exact-URL match, and a short pending window.
   ⚠️ **Same-URL race:** matching is by URL only, first match wins. If
   the human opens the identical URL inside that window, the human's
   tab can be auto-assigned to the agent. Mitigations: don't open the
   same URL while an agent launch is landing; the match is audited
   (`intent_matched`); takeover/revoke undoes it. This residual race
   is a known, accepted limit of URL-based routing, not a guarantee.
7. **No CDP fallback.** When UACF denies an action or is unavailable,
   agents must stop, not route around it by launching Chrome with
   `--remote-debugging-port`, attaching over raw CDP, or using another
   automation driver on the human's profile. The extension's `debugger`
   permission exists so the extension can act *inside a tab already
   assigned to that agent*, under broker authority. That is the only
   sanctioned use; it is not a general CDP back door.

## Approval flows

- **Claim approval.** An agent requesting existing tabs creates a claim.
  The human approves or denies it (side panel / human endpoints).
  **Auto-approve is OFF by default.** It turns on only if the operator
  sets `UACF_AUTO_APPROVE=1` in the broker process environment.
  ⚠️ With auto-approve on, any process holding a valid agent token can
  obtain tabs with no human click. That converts the token into the
  whole security boundary. Only enable it on a single-user machine where
  you accept that, and unset it when you stop needing it.
  **MCP broker autostart cannot enable it:** when the MCP server
  auto-starts the broker (health-check fails at a loopback
  `UACF_BROKER_URL`; disable with `UACF_BROKER_AUTOSTART=0`), it strips
  `UACF_AUTO_APPROVE` and `UACF_AGENT_TOKEN` from the broker child's
  environment and honours the snippet's `UACF_BROKER_DB`. Auto-approve
  is therefore only possible on a broker the operator started by hand
  with the variable set deliberately. If a broker is already running,
  autostart is a no-op and that broker's DB/env are authoritative.
- **Direct workspace creation over existing tabs is gated.** Creating a
  workspace over existing tab IDs (rather than claiming them) requires
  the auto-approve/approval path; an ordinary agent token cannot seize
  existing tabs that way. `open_workspace` (fresh tab) needs no claim
  approval because it takes no existing tab — but see principle 5:
  that fresh tab inherits the human's logged-in sessions.
- **Risky actions.** A risky action creates a pending `risky_requests`
  row — at broker denial (agent-described label) or when the extension's
  DOM fence blocks (authoritative category + element fingerprint + label;
  typed text is hashed into `params_hash`, never stored). The human
  approves/denies in the side panel or via human REST routes
  (`/v1/human/risky`, `approve-risky-request`, `deny-risky-request`);
  agents can only poll status. Approval is one-use, bound to
  workspace+tab+epoch+action+category+params hash (+ fingerprint when
  captured), expires 120s after approval, and the extension re-verifies
  category and fingerprint in-page before acting — a bare
  `risky_approved` boolean is never sufficient. Denial imposes a 120s
  re-ask cooldown. Legacy category pre-approval (`approve-risky`) still
  exists but is deduped/capped and category-bound in the payload; the
  pending-request flow is the preferred path.
- **Takeover / revoke.** The human can take over or emergency-revoke a
  workspace; after revocation the agent's commands for it must fail,
  including after a broker restart. (Restart persistence of revocation
  is exactly the kind of thing to verify in physical testing.)

## Watcher specifics (`watcher/uacf_watcher.ps1`)

- **No wildcard intent.** If an agent launches a browser with automation
  flags but no URL, the watcher logs the event and posts **nothing**.
  It never invents a catch-all URL to claim whatever tab appears.
- **Exact attribution.** An ancestor process counts as an agent only by
  exact executable name (`hermes.exe`, `claude.exe`, `codex.exe`,
  `cursor.exe`, `antigravity.exe`), or `node.exe`/`python.exe`/
  `pythonw.exe` running a script whose file name is exactly
  `hermes|claude|codex|cursor|antigravity` + `.js`/`.py`. Substring
  matches (a folder named `hermes`, `myclaude.exe`, `notcodex.py`) do
  not attribute. This is attribution for routing, not authentication —
  a local process can rename itself; the token + broker policy remain
  the authority, and human approval still gates claims.
- **Browser children excluded.** Processes with a `--type=` token
  (renderer, GPU, utility…) are ignored.
- **All URLs** on the launch line are extracted; each gets its own
  intent. URLs are logged as scheme+host only (query strings can carry
  secrets).
- **PID-reuse safe.** Seen-set key is PID + process CreationDate, pruned
  to live processes; the ancestor walk stops if a "parent" is younger
  than its child (reused PID).
- **Single instance** via a `Local\` named mutex (per logon session);
  structured JSON-lines log and a heartbeat file live under the data
  root (`logs/watcher.log.jsonl`, `watcher.heartbeat.json`) so "is it
  running?" is answerable without guessing. The log rotates at 5 MB
  (one `.1` backup kept); repeated `token_missing_waiting` /
  `poll_failed` lines are rate-limited to one per minute with a
  suppressed-repeat count, while the heartbeat keeps updating.
- **Loopback + config validation, fail loudly.** A non-loopback or
  malformed `UACF_BROKER_URL` refuses startup (the watcher token is
  never sent off-loopback). `watcher/config.json` values are
  type/range validated (`port` 1–65535, `pollSeconds` 1–60,
  `dataRoot` non-empty string, `agentMap` values valid principal IDs
  for allowlisted exes only); bad config throws instead of being
  silently ignored. Default agent IDs match provisioning:
  `hermes.exe`→`hermes-a`, `claude.exe`→`claude`, `codex.exe`→`codex`,
  `cursor.exe`→`cursor`, `antigravity.exe`→`antigravity`.
- **Seen / retry semantics.** A launch is marked seen only when every
  URL intent succeeded or failed *permanently* (HTTP 4xx except
  408/429 — e.g. `agent_not_found` for an unprovisioned ID, or a
  revoked watcher token — logged loudly as
  `intent_post_permanent_failure`). 5xx / 408 / 429 / network failures
  leave the launch unseen and it is retried on later polls with
  backoff (per-URL completion tracked, succeeded URLs not re-posted)
  while the browser process stays alive. A launch whose browser exits
  during a broker outage is still lost — intents are not queued to
  disk, deliberately: very late claims are worse than missed routing.
- **Token file** (`~/Documents/UACF/token.uacf-watcher.local.json` by
  default) is created empty by the installer and ACL'd to the current
  user's SID (`icacls /inheritance:r`, SID-based grant) *before* the
  token is written into it, so the secret never sits under inherited
  ACLs. An existing token file is JSON-validated (token present,
  principal `uacf-watcher`, exactly the `intent` scope) and re-ACL'd;
  an invalid one fails the install loudly. Keep it that way; never
  commit it (see `.gitignore`).

## Tokens and secrets

Provisioning is `broker.admin` against the canonical DB (or
`UACF_BROKER_DB` if you overrode it — everywhere, consistently):

```powershell
py -3 -m broker.admin provision hermes-a --type agent
py -3 -m broker.admin provision marcus   --type human
py -3 -m broker.admin list
py -3 -m broker.admin rotate hermes-a
py -3 -m broker.admin revoke hermes-a
```

Tokens print once at provision/rotate. Rotate invalidates the old
token immediately (update the agent config, restart its MCP server);
revoke blocks the token (a later rotate re-issues and re-enables that
principal). IDs must match the watcher agent map or intents fail
permanently with `agent_not_found`.

- One token per agent/profile. Revoke per agent without disturbing
  others. Never paste tokens into configs you commit — the snippets in
  `configs/` use placeholders; supply the real value from the client's
  environment/secret mechanism.
- `.gitignore` covers broker DBs, token files, `__pycache__`, and logs,
  but ignore rules are a safety net, not a control. Check `git status`
  before committing anyway.
- If a token leaks: revoke that principal in the broker first, then
  rotate. Deleting files does not revoke anything.

## Install checklist (security-relevant steps)

1. Provision principals (above) into the canonical DB
   `~/Documents/UACF/uacf-broker.sqlite3`.
2. Broker on loopback, `UACF_AUTO_APPROVE` unset (default-deny +
   human approval) — hand-started or MCP-autostarted (autostart
   strips auto-approve and the agent token; see Approval flows).
3. Extension (0.10.0) loaded unpacked from this repo's `extension/`;
   confirm the extension ID before wiring the native host.
4. Native host: fill `native-host/com.udit.uacf.json.template` into
   `native-host/com.udit.uacf.json` — extension ID, and `path` set to
   the absolute path of `native-host/uacf-native-host.bat` (forward
   slashes fine). The `.bat` defaults `UACF_BROKER_DB` to the
   canonical DB and runs `py -3 uacf_native_host.py` (the `py`
   launcher must be on PATH; nothing may echo to stdout — it is the
   native-messaging channel). Register per-user `HKCU`, not `HKLM`:

   ```powershell
   New-Item -Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.udit.uacf' -Force | Out-Null
   Set-ItemProperty -Path 'HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.udit.uacf' -Name '(Default)' -Value 'C:\path\to\uacf-browser\native-host\com.udit.uacf.json'
   ```

   Brave/Edge use their vendor keys (see `README.md`). Restart the
   browser after registering.
5. Watcher via `watcher/install-watcher.ps1` (canonical data root by
   default); confirm the token ACL, the scheduled task, the heartbeat
   file updating, and the installer's broker `/health` verification —
   it checks `ok=true` **and** a UACF `service` name, and calls out a
   non-UACF process squatting on the port instead of trusting it.
6. Per-agent MCP snippets from `configs/` with per-agent tokens.
7. Smoke test the *deny* paths, not just the happy path: human tab
   refused, other agent's tab refused, claim waits for approval, risky
   action waits for approval, URL-less automation launch produces a
   log line and no intent, and an agent token attempting to register
   an intent is refused (watcher-only).

## Uninstall

1. Watcher: `Stop-ScheduledTask -TaskName 'UACF Watcher'`, then
   `Unregister-ScheduledTask -TaskName 'UACF Watcher' -Confirm:$false`.
2. Revoke the `uacf-watcher` principal (and any agent principals you are
   retiring): `py -3 -m broker.admin revoke uacf-watcher`. Removing
   files/tasks does **not** revoke tokens.
3. Delete token files from `~/Documents/UACF`; delete
   `uacf-broker.sqlite3` only if you intend to destroy all
   principals/workspaces/audit history.
4. Remove the native-messaging registry key
   `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.udit.uacf`
   and the filled manifest.
5. Remove the unpacked extension from `chrome://extensions`.
6. Remove the UACF MCP entries from each agent's config
   (`configs/README.md` lists the files).

## Known limits / honesty box

- **Physical Windows proof: NOT RUN** for this change set. Scheduled
  task behaviour, `icacls` ACLs, the `uacf-native-host.bat` launcher,
  native-messaging registry wiring, and the extension in a real Chrome
  profile still need a real Windows run. Linux/virtual test results
  must not be reported as Windows proof.
- Intent auto-assign matches by exact URL, first unassigned tab wins:
  the same-URL race (principle 6) is residual and accepted, mitigated
  by audit + takeover/revoke, not eliminated.
- `open_workspace` tabs inherit the human profile's logged-in sessions
  (principle 5). There is no per-agent browser identity in this design.
- Process-name attribution is routing, not identity proof (see above).
- A malicious local process running as your user is largely outside
  this threat model: it can read what you can read. UACF's boundary is
  *agents acting through the broker*, not same-user malware.
- **LICENSE: missing.** No license file exists yet; adding one is an
  owner decision. Until then, default copyright applies.

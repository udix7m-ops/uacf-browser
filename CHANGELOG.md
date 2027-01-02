# Changelog

## Extension 0.10.0 / Broker 0.4.0 — 2027-01-02 (daily loop)

Risky-approval pending requests + sidepanel UI (the top remaining gap).

- New `risky_requests` queue: a blocked risky action (broker denial or
  extension DOM fence) becomes a pending request showing agent, element
  label, tab/origin, category and fingerprint. Sidepanel "Risky
  approvals" section (above claims) with live expiry countdown,
  Approve once / Deny, badge count; human REST parity
  (`/v1/human/risky`, `approve-risky-request`, `deny-risky-request`),
  agent status poll (`/v1/risky/status`, SDK `risky_request_status`).
- Approval is one-use and bound: workspace+tab+epoch+action+category+
  params hash (+ element fingerprint when extension-captured), 120s
  approval window, agent retries the identical action. Typed text is
  hashed, never stored. Deny imposes a 120s re-ask cooldown.
- Fixed cross-category exploit: payload now carries `risky_category` +
  `risky_fingerprint`; extension verifies both (in-page recheck
  included) — a bare boolean no longer authorizes any risky element.
  SDK no-label risky clicks are no longer a deadlock: the extension
  block creates the request.
- Legacy `approve_risky` deduped/capped, category-bound in payload.
  Requests expire on takeover/revoke/principal-revoke; cleanup purges
  old rows. Native host outbound cap is Chrome's 1 MB (was 16 MiB) and
  oversized human-op results keep their request_id. CI: read-only
  permissions, timeout, config parse checks (still test-only).
- Tests: 70 Python (10 new). Physical Windows/Chrome: NOT RUN.
  Remaining: watcher token-to-loopback-squatter + redirected-Documents
  data-root split (audited, not fixed today), LICENSE decision,
  same-URL intent race, open_workspace session inheritance.

## Extension 0.9.0 / Broker 0.3.0 — 2027-01-02

Security hardening release after full inspection + fix loops with
re-inspection. Virtual proof: 60 Python tests, extension mock harnesses,
REST/native/MCP end-to-end on Linux. Physical Windows/Chrome: NOT RUN yet.

- Default-deny enforced: auto-approve opt-in only, human tabs never
  claimable, direct workspace creation requires human approval.
- Watcher-only exact-URL intents (wildcard removed); same-URL race documented.
- Action allowlist; one-time, tab-bound risky approval; extension honours
  only the broker's top-level approval flag.
- Dispatch re-fencing, command TTL/cancel, terminal revoke, no lock stealing.
- Origin locks exact-agent and inventory-derived; token scopes,
  revoke cascade, rotate/revoke/provision admin CLI.
- Claim-status/status surfaces; MCP 8 tools, error codes propagated,
  notification safety, broker autostart env stripping.
- Extension: known-group-only, monotonic epoch, sender auth, snapshot
  redaction + risk lexicon + ref binding, trusted-event takeover,
  truthful notch/sidepanel health, premium sidepanel.
- Watcher: exact attribution, loopback validation, log rotation,
  canonical `~/Documents/UACF` data root, native-host launcher,
  per-agent MCP config examples, SECURITY.md, tests, .gitignore.

Known exceptions: intent same-URL race; `open_workspace` tabs inherit the
human profile's logged-in sessions. No LICENSE yet (owner decision).

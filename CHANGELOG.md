# Changelog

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

<div align="center">

# UACF — Universal Agent Control Framework

**One real browser. Every agent. Always under your control.**

UACF gives Hermes, Claude Code, Codex, Cursor, Antigravity — and any other MCP-capable agent —
a shared, visible, human-supervised way to work in your actual Chrome browser,
with your sessions, your tabs, and a clear hand-off whenever you want to step in.

[![MCP](https://img.shields.io/badge/protocol-MCP-6f42c1)](#connect-your-agent)
[![Broker](https://img.shields.io/badge/broker-127.0.0.1%3A8765-blue)](#architecture)
[![Browser](https://img.shields.io/badge/browser-Chrome%20extension-green)](#architecture)
[![Agents](https://img.shields.io/badge/agents-Hermes%20%C2%B7%20Claude%20%C2%B7%20Codex%20%C2%B7%20Cursor%20%C2%B7%20Antigravity-orange)](#connect-your-agent)

</div>

---

## Why UACF?

Most browser automation gives each agent its own throwaway, headless browser: logged out, invisible, and impossible to supervise. UACF takes the opposite approach.

- **Your browser, not a sandbox.** Agents work in the Chrome you already use — signed in, with your history, extensions, and open tabs.
- **One control plane for every agent.** A single local broker exposes the same MCP tools to every agent family, so switching agents never means switching browsers.
- **Visible by design.** You can see which agent is acting, in which tab group, at any moment — and take over instantly.
- **Local-first.** The broker listens on `127.0.0.1:8765`. Each bot gets its own token. Nothing needs to leave your machine.

## Features

### 🗂️ Tab grouping, per agent family

Every agent family gets **one dedicated tab group**. Tabs an agent opens are grouped, labeled, and reused — `uacf_open` navigates an existing tab instead of piling up duplicates. Your own tabs stay untouched, and you can always tell at a glance whose tab is whose.

### 🔔 The notch — ambient agent presence

A small, unobtrusive **notch** sits on the page while an agent is working. It shows live agent activity without stealing focus or covering content, so you always know when an agent is acting in a tab — and when it has finished.

### ✋ Human takeover

At any point you can **take over** the tab an agent is using. The takeover overlay makes the hand-off explicit: the agent pauses, you drive — sign in, solve a check, approve something sensitive — then hand control back and the agent resumes where it left off.

### 🔌 MCP for every agent

UACF speaks the **Model Context Protocol**, so the same browser is available to every agent you run, across all of their bots, sessions, and projects — including ones you create later. Configure it once per agent family (see below) and every session inherits it.

### 🧭 A complete browser toolset

Agents get a compact, predictable set of tools — no CDP fallback, no surprises:

| Tool | What it does |
| --- | --- |
| `uacf_health` | Check that the broker and extension are reachable |
| `uacf_tabs` | List open tabs and their groups |
| `uacf_open` | Open a URL, reusing an existing tab when possible |
| `uacf_navigate` | Navigate a tab to a new URL |
| `uacf_screenshot` | Capture the current page |
| `uacf_snapshot` | Read the page as a structured accessibility snapshot |
| `uacf_dom` | Inspect the page DOM |
| `uacf_click` | Click an element |
| `uacf_type` | Type text into a field |
| `uacf_key` | Press a key or key combination |
| `uacf_scroll` | Scroll the page |
| `uacf_history` | Move back or forward in tab history |
| `uacf_close` | Close a tab |
| `uacf_wait` | Wait for a page state or delay |

## Architecture

UACF is four small pieces with one job each:

```text
┌─────────────┐   MCP (stdio)   ┌──────────────┐   native messaging   ┌───────────────┐
│  Any agent  │ ──────────────▶ │    Broker    │ ───────────────────▶ │   Extension   │
│ Hermes etc. │                 │ 127.0.0.1:   │                      │  (in Chrome)  │
└─────────────┘                 │     8765     │                      └───────┬───────┘
                                └──────▲───────┘                              │
                                       │                              groups · notch
                                ┌──────┴───────┐                      takeover · tabs
                                │   Watcher    │
                                │ keeps new    │
                                │ profiles in  │
                                │     sync     │
                                └──────────────┘
```

| Component | Directory | Role |
| --- | --- | --- |
| **Extension** | [`extension/`](extension/) | Runs inside Chrome. Owns tab groups, the notch, the takeover overlay, the sidebar, and page interaction. |
| **Broker** | [`broker/`](broker/) | The local control plane. Hosts the MCP server (`mcp_server.py`), routes tool calls to the extension, and issues a separate token per bot. |
| **MCP server** | [`broker/mcp_server.py`](broker/mcp_server.py) | The stdio MCP endpoint every agent connects to. Tool definitions live in [`broker/mcp_tools.json`](broker/mcp_tools.json). |
| **Native host** | [`native-host/`](native-host/) | Chrome native-messaging bridge between the extension and the broker (`com.udit.uacf`). |
| **Watcher** | [`watcher/`](watcher/) | Watches for new agent profiles (e.g. future Hermes bots) and installs the UACF MCP config into them automatically. |

Design rules that hold across the whole system:

1. **Reuse, don't duplicate** — an existing tab is navigated before a new one is opened.
2. **One group per agent family** — never a group per session, never loose agent tabs.
3. **Own token per bot** — agents are individually identifiable and individually revocable.
4. **No CDP fallback** — if UACF can't do it through the extension, it says so.
5. **The human can always take over.**

## Connect your agent

> Replace `/path/to/uacf-browser` below with the absolute path to your clone of this repository.
> The MCP server is [`broker/mcp_server.py`](broker/mcp_server.py); the broker it talks to runs on `http://127.0.0.1:8765`.

### Hermes — per profile

Hermes is configured **per profile**, so each bot is separate and individually tokened. Add UACF to each profile's `config.yaml`:

```yaml
# <hermes-profile>/config.yaml
mcp_servers:
  uacf:
    command: python
    args:
      - /path/to/uacf-browser/broker/mcp_server.py
```

The [watcher](watcher/) keeps this true over time: when a new Hermes profile appears, it installs the same config automatically, so future bots are connected from their first session.

### Claude Code — all sessions

Add UACF to your user config, `~/.claude.json`, and every Claude Code session picks it up:

```json
{
  "mcpServers": {
    "uacf": {
      "command": "python",
      "args": ["/path/to/uacf-browser/broker/mcp_server.py"]
    }
  }
}
```

### Codex — all sessions

Add UACF to `~/.codex/config.toml`:

```toml
[mcp_servers.uacf]
command = "python"
args = ["/path/to/uacf-browser/broker/mcp_server.py"]
```

### Cursor — all projects

Add UACF to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "uacf": {
      "command": "python",
      "args": ["/path/to/uacf-browser/broker/mcp_server.py"]
    }
  }
}
```

### Antigravity — all workspaces

Add UACF to `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "uacf": {
      "command": "python",
      "args": ["/path/to/uacf-browser/broker/mcp_server.py"]
    }
  }
}
```

### Any other MCP agent

If it speaks MCP over stdio, it can drive UACF. Point it at the same server:

```text
command: python
args:    /path/to/uacf-browser/broker/mcp_server.py
```

## Verify the connection

After configuring an agent:

1. Start a fresh session and confirm the `uacf_*` tools are listed.
2. Call `uacf_health` — the broker and extension should both report reachable.
3. Call `uacf_open` with a URL — it should appear in that agent family's tab group, with the notch showing activity.

If the tools are missing, check that the path to `broker/mcp_server.py` is absolute and correct, and that the broker is running on `127.0.0.1:8765`. See [`INSTALL-MCP.txt`](INSTALL-MCP.txt) for the original install notes.

## Repository layout

```text
uacf-browser/
├── extension/      Chrome extension — tab groups, notch, takeover, sidebar
├── broker/         Local broker + MCP server (127.0.0.1:8765)
├── native-host/    Chrome native-messaging host manifest template
├── watcher/        Keeps new agent profiles configured automatically
└── INSTALL-MCP.txt Install notes for every supported agent
```

---

<div align="center">

**UACF — every agent, one browser, your hand always on the wheel.**

</div>

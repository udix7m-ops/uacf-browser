"""Native Messaging host com.udit.uacf: framed JSON <-> broker command queue.
Reads extension messages on stdin, pushes queued broker commands to extension.
Shared DB default: ~/Documents/UACF/uacf-broker.sqlite3 (same file as the
REST adapter); UACF_BROKER_DB overrides. No secrets in code.
"""
import json
import os
import re
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from broker.core import Broker, UACFError  # noqa: E402

MAX_FRAME = 16 * 1024 * 1024  # 16 MiB inbound frame cap
MAX_OUTBOUND = 1024 * 1024  # Chrome caps host->extension messages at 1 MB
_SAFE_CODE = re.compile(r"^[a-z0-9_]+$")

_default_db = os.path.join(os.path.expanduser("~"), "Documents", "UACF", "uacf-broker.sqlite3")
broker = None  # lazily created so importing this module has no side effects
lock = threading.Lock()


def get_broker():
    global broker
    if broker is None:
        path = os.environ.get("UACF_BROKER_DB", _default_db)
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        broker = Broker(path)
    return broker


def _safe_code(exc, fallback="internal_error"):
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and _SAFE_CODE.match(code) else fallback


def send(obj, stream=None):
    """Frame and write one message. Oversized payloads are never written;
    a small error frame is sent instead. Returns True if obj was sent."""
    stream = stream if stream is not None else sys.stdout.buffer
    data = json.dumps(obj).encode()
    if len(data) > MAX_OUTBOUND:
        err = {"kind": "error", "error": "message_too_large"}
        if isinstance(obj, dict) and obj.get("kind") == "human_op_result":
            # Keep the request_id so the extension waiter resolves instead
            # of hanging until its timeout.
            err = {"kind": "human_op_result", "request_id": obj.get("request_id"),
                   "result": {"error": "message_too_large"}}
        data = json.dumps(err).encode()
        with lock:
            stream.write(struct.pack("<I", len(data)))
            stream.write(data)
            stream.flush()
        return False
    with lock:
        stream.write(struct.pack("<I", len(data)))
        stream.write(data)
        stream.flush()
    return True


def pump_commands():
    while True:
        try:
            for cmd in get_broker().next_commands():
                try:
                    send(cmd)
                except Exception:
                    pass  # one bad command must not kill the pump
        except Exception:
            pass
        time.sleep(0.5)


class FrameTooLarge(Exception):
    pass


def _read_exact(stream, n):
    chunks = []
    remaining = n
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_frame(stream):
    """Read one framed message. Returns the parsed object, or None on EOF.
    Raises FrameTooLarge (stream unrecoverable) or ValueError (bad JSON)."""
    header = _read_exact(stream, 4)
    if len(header) < 4:
        return None
    (n,) = struct.unpack("<I", header)
    if n > MAX_FRAME:
        raise FrameTooLarge(n)
    raw = _read_exact(stream, n)
    if len(raw) < n:
        return None  # truncated frame / EOF
    return json.loads(raw.decode("utf-8"))


def handle_message(msg, send_fn=send):
    """Handle one extension message. Never raises: failures ack an error."""
    if not isinstance(msg, dict):
        send_fn({"kind": "ack", "for": None, "ok": False, "error": "invalid_message"})
        return
    kind = msg.get("kind")
    try:
        b = get_broker()
        if kind == "action_result" and msg.get("command_id"):
            b.record_result(msg["command_id"], msg)
        elif kind == "inventory":
            b.record_inventory(msg.get("tabs"))
        elif kind == "assigned":
            try:
                b.extension_event(msg)
            finally:
                if msg.get("command_id"):
                    b.record_result(msg["command_id"], msg)
        elif kind == "error" and msg.get("command_id"):
            b.record_result(msg["command_id"], msg)
        elif kind in ("human", "revoked", "released", "tab_seen", "tab_removed", "risky_blocked"):
            b.extension_event(msg)
        elif kind == "human_op":
            try:
                result = b.extension_human_op(msg)
            except Exception as e:
                # Sanitized: broker error code only, never str(e)/internals.
                result = {"error": _safe_code(e, "human_op_failed")}
            send_fn({"kind": "human_op_result",
                     "request_id": msg.get("request_id"), "result": result})
            return
        elif kind in ("hello", "heartbeat"):
            pass  # liveness only, not authority
        else:
            send_fn({"kind": "ack", "for": kind, "ok": False,
                     "error": "unknown_kind"})
            return
        send_fn({"kind": "ack", "for": kind, "ok": True})
    except Exception as e:
        try:
            send_fn({"kind": "ack", "for": kind, "ok": False,
                     "error": _safe_code(e)})
        except Exception:
            pass


def main():
    get_broker()
    threading.Thread(target=pump_commands, daemon=True).start()
    stream = sys.stdin.buffer
    while True:
        try:
            msg = read_frame(stream)
        except FrameTooLarge:
            # Cannot resync the byte stream; fail closed after an error ack.
            try:
                send({"kind": "error", "error": "frame_too_large"})
            except Exception:
                pass
            return
        except (ValueError, UnicodeDecodeError):
            try:
                send({"kind": "ack", "for": None, "ok": False, "error": "invalid_json"})
            except Exception:
                pass
            continue
        except Exception:
            continue  # per-message failure must never kill the host
        if msg is None:
            return  # EOF
        handle_message(msg)


if __name__ == "__main__":
    main()

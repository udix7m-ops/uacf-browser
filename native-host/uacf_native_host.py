"""Native Messaging host com.udit.uacf: framed JSON <-> broker command queue.
Reads extension messages on stdin, pushes queued broker commands to extension.
Env: UACF_BROKER_DB (same SQLite file as REST adapter). No secrets in code.
"""
import json, os, struct, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from broker.core import Broker

broker = Broker(os.environ.get("UACF_BROKER_DB", "uacf-broker.sqlite3"))
lock = threading.Lock()

def send(obj):
    data = json.dumps(obj).encode()
    with lock:
        sys.stdout.buffer.write(struct.pack("<I", len(data))); sys.stdout.buffer.write(data); sys.stdout.buffer.flush()

def pump_commands():
    while True:
        try:
            for cmd in broker.next_commands(): send(cmd)
        except Exception: pass
        time.sleep(0.5)

def main():
    threading.Thread(target=pump_commands, daemon=True).start()
    while True:
        header = sys.stdin.buffer.read(4)
        if len(header) < 4: return
        (n,) = struct.unpack("<I", header)
        if n > 1024 * 1024: return  # native messaging cap; fail closed
        raw = sys.stdin.buffer.read(n)
        try: msg = json.loads(raw.decode("utf-8"))
        except Exception: continue
        if msg.get("kind") == "action_result" and msg.get("command_id"):
            broker.record_result(msg["command_id"], msg)
        elif msg.get("kind") == "inventory":
            broker.record_inventory(msg.get("tabs"))
        elif msg.get("kind") in ("human","revoked","released","assigned","tab_seen"):
            broker.extension_event(msg)
        elif msg.get("kind") == "human_op":
            try: result = broker.extension_human_op(msg)
            except Exception as e: result = {"error": str(e)}
            send({"kind": "human_op_result", "request_id": msg.get("request_id"), "result": result}); continue
        # hello/heartbeat/takeover/revoke reports are acknowledged, not trusted
        # as authority: broker state changes only via authenticated REST/human UI.
        send({"kind": "ack", "for": msg.get("kind")})

if __name__ == "__main__":
    main()

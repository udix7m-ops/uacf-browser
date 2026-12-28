"""Minimal MCP stdio server: agent tools only, human ops absent.
Env: UACF_BROKER_URL (default http://127.0.0.1:8765), UACF_AGENT_TOKEN.
"""
import json, os, sys, urllib.request
BASE=os.environ.get("UACF_BROKER_URL","http://127.0.0.1:8765"); TOKEN=os.environ.get("UACF_AGENT_TOKEN","")
TOOLS=[
 {"name":"uacf_request_claim","description":"Request human-approved workspace for tab IDs","inputSchema":{"type":"object","properties":{"conversation_id":{"type":"string"},"tab_ids":{"type":"array","items":{"type":"integer"}},"urls":{"type":"array","items":{"type":"string"}}},"required":["conversation_id","tab_ids"]}},
 {"name":"uacf_open","description":"Open fresh tab in own UACF workspace","inputSchema":{"type":"object","properties":{"conversation_id":{"type":"string"},"url":{"type":"string"}},"required":["conversation_id","url"]}},
 {"name":"uacf_inventory","description":"List tabs extension reported","inputSchema":{"type":"object","properties":{}}},
 {"name":"uacf_command","description":"If error paused_by_human: STOP, wait for human Done, do not re-claim. Run navigate/read_snapshot/click_ref/type_ref/screenshot/open_tab/scroll/press_key/wait_for/extract/hover_ref/select_ref on assigned tab","inputSchema":{"type":"object","properties":{"workspace_id":{"type":"string"},"tab_id":{"type":"integer"},"action":{"type":"string"},"params":{"type":"object"}},"required":["workspace_id","tab_id","action"]}},
 {"name":"uacf_command_status","description":"Poll command result","inputSchema":{"type":"object","properties":{"command_id":{"type":"string"}},"required":["command_id"]}},
 {"name":"uacf_release","description":"Release own workspace","inputSchema":{"type":"object","properties":{"workspace_id":{"type":"string"}},"required":["workspace_id"]}},
]
def post(path,data):
    req=urllib.request.Request(BASE+path,data=json.dumps(data).encode(),headers={"Content-Type":"application/json","Authorization":"Bearer "+TOKEN})
    with urllib.request.urlopen(req,timeout=15) as r: return json.loads(r.read())
def call(name,a):
    if name=="uacf_open": return post("/v1/open",a)
    if name=="uacf_request_claim": return post("/v1/claims",a)
    if name=="uacf_inventory": return post("/v1/inventory",{})
    if name=="uacf_command": return post("/v1/commands",a)
    if name=="uacf_command_status": return post("/v1/command-status",a)
    if name=="uacf_release": return post("/v1/release",a)
    raise ValueError("unknown_tool")
for line in sys.stdin:
    try:
        m=json.loads(line); mid=m.get("id"); method=m.get("method")
        if method=="initialize": result={"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"uacf","version":"0.2.0"}}
        elif method=="tools/list": result={"tools":TOOLS}
        elif method=="tools/call":
            out=call(m["params"]["name"],m["params"].get("arguments") or {})
            result={"content":[{"type":"text","text":json.dumps(out)}]}
        else: result={}
        if mid is not None: print(json.dumps({"jsonrpc":"2.0","id":mid,"result":result}),flush=True)
    except Exception as e:
        print(json.dumps({"jsonrpc":"2.0","id":m.get("id") if 'm' in locals() else None,"error":{"code":-32000,"message":str(e)}}),flush=True)
# UACF self-start: broker+watcher hidden, no PowerShell windows
import subprocess, socket
def _up():
    try:
        s=socket.create_connection(("127.0.0.1",8765),0.5); s.close(); return True
    except: return False
def ensure_broker():
    if _up(): return
    root=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pyw=sys.executable.replace("python.exe","pythonw.exe")
    subprocess.Popen([pyw,os.path.join(root,"broker","rest_adapter.py")],cwd=root,creationflags=0x08000000 if os.name=="nt" else 0,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
ensure_broker()

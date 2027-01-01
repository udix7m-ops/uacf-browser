"""Local admin CLI: provision/rotate/revoke/list principals. Token printed once.
DB: UACF_BROKER_DB or ~/Documents/UACF/uacf-broker.sqlite3 (shared default)."""
import argparse, os, sys
from .core import Broker, UACFError
def main(argv=None):
    ap=argparse.ArgumentParser(prog="broker.admin"); sub=ap.add_subparsers(dest="cmd",required=True)
    p=sub.add_parser("provision"); p.add_argument("id"); p.add_argument("--type",default="agent",choices=["agent","human","watcher"]); p.add_argument("--scopes",default=None); p.add_argument("--ttl-days",type=float,default=None)
    for name in ("rotate","revoke"):
        p=sub.add_parser(name); p.add_argument("id")
    sub.add_parser("list")
    a=ap.parse_args(argv)
    db=os.environ.get("UACF_BROKER_DB") or os.path.join(os.path.expanduser("~"),"Documents","UACF","uacf-broker.sqlite3")
    b=Broker(db)
    try:
        if a.cmd=="provision":
            scopes=tuple(a.scopes.split(",")) if a.scopes else None  # core defaults: agent=browser, human=human, watcher=intent
            print(b.register(a.id,a.type,scopes,ttl_seconds=a.ttl_days*86400 if a.ttl_days else None))
        elif a.cmd=="rotate": print(b._rotate_token(a.id))
        elif a.cmd=="revoke": print(b._revoke_principal(a.id))
        elif a.cmd=="list":
            for r in b.list_principals(): print(r)
    except UACFError as e:
        print(f"error: {e.code}",file=sys.stderr); return 1
    return 0
if __name__=="__main__": raise SystemExit(main())

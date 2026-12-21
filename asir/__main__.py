"""Admin CLI:  python -m asir --db asir.db bans | ban KEY [SECONDS] | unban KEY | usage | scan TEXT"""
from __future__ import annotations

import argparse
import json
import sys
import time

from .abuse import AbuseDetector
from .config import Config
from .shield import Shield
from .storage import Storage


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="asir", description="Asir admin tool")
    p.add_argument("--db", default="asir.db", help="path to the SQLite file used by your bot")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("bans", help="list active bans")
    b = sub.add_parser("ban", help="ban a user key")
    b.add_argument("key")
    b.add_argument("seconds", nargs="?", type=float)
    u = sub.add_parser("unban", help="lift a ban")
    u.add_argument("key")
    sub.add_parser("usage", help="today's top token consumers")
    sc = sub.add_parser("scan", help="score a text with the jailbreak / injection shield (reads stdin if no TEXT)")
    sc.add_argument("text", nargs="?")
    sc.add_argument("--document", action="store_true", help="treat the text as untrusted retrieved content")
    args = p.parse_args(argv)

    if args.cmd == "scan":
        text = args.text if args.text is not None else sys.stdin.read()
        rep = Shield().scan(text, source="document" if args.document else "user")
        print(json.dumps(rep.as_dict(), ensure_ascii=False, indent=2))
        return 2 if rep.blocked else (1 if rep.suspicious else 0)

    st = Storage(args.db)
    det = AbuseDetector(Config(db_path=args.db), st)
    now = time.time()
    if args.cmd == "bans":
        rows = st.list_bans(now)
        if not rows:
            print("no active bans")
        for key, until, level, reason in rows:
            print(f"{key}\tlevel={level}\t{int(until - now)}s left\t{reason}")
    elif args.cmd == "ban":
        secs = det.ban(args.key, args.seconds, "cli")
        print(f"banned {args.key} for {int(secs)}s")
    elif args.cmd == "unban":
        det.unban(args.key)
        print(f"unbanned {args.key}")
    elif args.cmd == "usage":
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        for key, used in st.top_usage(day):
            print(f"{key}\t{used}")
        print(f"global\t{st.get_usage('__global__', day)}")
    st.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""当班人员使用的命令行入口。

示例：
  python -m labelstation.cli admit --work-root ./run
  python -m labelstation.cli loop --work-root ./run --interval 0.2
  python -m labelstation.cli status --work-root ./run
  python -m labelstation.cli cancel --work-root ./run --ticket work-001 --revision 1
  python -m labelstation.cli revoke --work-root ./run
  python -m labelstation.cli cleanup --work-root ./run --ticket work-002 --revision 1
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .engine import Engine
from .manifest import load_manifest


def _build(args):
    root = Path(__file__).resolve().parents[1]
    manifest = load_manifest(root / "data" / "materials.json")
    return root, manifest, Engine(root, manifest, Path(args.work_root).resolve(),
                                  timeout=args.timeout)


def cmd_admit(args):
    _, _, engine = _build(args)
    engine.admit_all()
    print(json.dumps(engine.status(), ensure_ascii=False, indent=1))


def cmd_once(args):
    _, _, engine = _build(args)
    engine.admit_all()
    rec = engine.run_once(args.ticket, args.revision)
    print(json.dumps(_row(engine, rec), ensure_ascii=False, indent=1))


def cmd_loop(args):
    _, _, engine = _build(args)
    engine.admit_all()
    idle_rounds = 0
    while True:
        engine.apply_revocations()
        actionable = [r for r in engine.store.all()
                      if r.state in ("WAITING", "FAILED", "UNKNOWN")
                      and not _is_blocked(engine, r)]
        if not actionable:
            idle_rounds += 1
            if args.max_rounds and idle_rounds >= args.max_rounds:
                break
            time.sleep(args.interval)
            continue
        idle_rounds = 0
        rec = sorted(actionable, key=lambda r: (r.ticket_id, r.revision))[0]
        engine.run_once(rec.ticket_id, rec.revision)
        if args.once:
            break
    print(json.dumps(engine.status(), ensure_ascii=False, indent=1))


def _is_blocked(engine, rec):
    ticket = engine.manifest.ticket(rec.ticket_id, rec.revision)
    return engine.manifest.is_revoked(ticket.asset, ticket.asset_version)


def _row(engine, rec):
    for row in engine.status():
        if row["ticket"] == rec.ticket_id and row["revision"] == rec.revision:
            return row
    return {"ticket": rec.ticket_id, "revision": rec.revision,
            "state": rec.state, "note": rec.note}


def cmd_status(args):
    _, _, engine = _build(args)
    payload = {
        "tickets": engine.status(),
        "delivered_groups": engine.delivered_groups(),
    }
    print(json.dumps(payload, ensure_ascii=False, indent=1))


def cmd_cancel(args):
    _, _, engine = _build(args)
    rec = engine.cancel(args.ticket, args.revision)
    print(json.dumps(_row(engine, rec), ensure_ascii=False, indent=1))


def cmd_revoke(args):
    _, _, engine = _build(args)
    changed = engine.apply_revocations()
    print(json.dumps([_row(engine, r) for r in changed] or "无新撤回",
                     ensure_ascii=False, indent=1))


def cmd_replace(args):
    root, manifest, engine = _build(args)
    new_ticket = manifest.ticket(args.ticket, args.new_revision)
    old, new = engine.replace_revision(args.ticket, args.old_revision, new_ticket)
    print(json.dumps({"cancelled": _row(engine, old),
                      "admitted": _row(engine, new)}, ensure_ascii=False, indent=1))


def cmd_cleanup(args):
    _, _, engine = _build(args)
    reopenable = engine.cleanup(args.ticket, args.revision)
    print(json.dumps({"ticket": args.ticket, "revision": args.revision,
                      "slot_reopenable": reopenable}, ensure_ascii=False, indent=1))


def cmd_selfcheck(args):
    """独立验证隔离设施在本机真实生效（进程效果，而非合成回执）。"""
    from .sandbox_probe import run_selfcheck
    run_selfcheck(Path(args.work_root).resolve())


def build_parser():
    parser = argparse.ArgumentParser(description="瓶标排版工位")
    parser.add_argument("--work-root", default="./run", help="工位私有工作根目录")
    parser.add_argument("--timeout", type=float, default=30.0)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("admit").set_defaults(func=cmd_admit)

    once = sub.add_parser("once")
    once.add_argument("--ticket", required=True)
    once.add_argument("--revision", type=int, required=True)
    once.set_defaults(func=cmd_once)

    loop = sub.add_parser("loop")
    loop.add_argument("--interval", type=float, default=0.5)
    loop.add_argument("--max-rounds", type=int, default=0)
    loop.add_argument("--once", action="store_true")
    loop.set_defaults(func=cmd_loop)

    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("revoke").set_defaults(func=cmd_revoke)

    cancel = sub.add_parser("cancel")
    cancel.add_argument("--ticket", required=True)
    cancel.add_argument("--revision", type=int, required=True)
    cancel.set_defaults(func=cmd_cancel)

    replace = sub.add_parser("replace")
    replace.add_argument("--ticket", required=True)
    replace.add_argument("--old-revision", type=int, required=True)
    replace.add_argument("--new-revision", type=int, required=True)
    replace.set_defaults(func=cmd_replace)

    cleanup = sub.add_parser("cleanup")
    cleanup.add_argument("--ticket", required=True)
    cleanup.add_argument("--revision", type=int, required=True)
    cleanup.set_defaults(func=cmd_cleanup)

    selfcheck = sub.add_parser("selfcheck")
    selfcheck.set_defaults(func=cmd_selfcheck)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        args.func(args)
    except Exception as exc:  # 面向当班人员的统一错误出口
        print("错误: %s" % exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

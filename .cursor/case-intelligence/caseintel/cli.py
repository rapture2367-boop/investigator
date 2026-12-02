"""Command-line interface: python3 .cursor/case-intelligence/case_memory.py <command> ...

Read commands never fail the caller: if memory is unavailable they print a
short notice and exit 0 so the investigation continues.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import render
from .config import load_config
from .memory import Memory
from .normalize import CERTAINTIES, CONFIDENCES, VERDICTS, ValidationError
from .secops import draft_from_dedup

READ_COMMANDS = {"lookup", "recurring", "case", "related", "frequency", "verdicts", "status"}


def _load_json(path: str) -> Any:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _add_query_args(p: argparse.ArgumentParser) -> None:
    g = p.add_argument_group("alert attributes (all optional, repeatable where plural)")
    g.add_argument("--case-id")
    g.add_argument("--source-system", help="namespace for case ids, e.g. google-secops (default: default)")
    g.add_argument("--detection", help="detection / rule name as shown by the provider")
    g.add_argument("--provider", help="detection source, e.g. 'CrowdStrike Falcon'")
    g.add_argument("--host", action="append", default=[])
    g.add_argument("--device-id", action="append", default=[])
    g.add_argument("--user", action="append", default=[])
    g.add_argument("--hash", action="append", default=[], help="MD5/SHA1/SHA256")
    g.add_argument("--file-path", action="append", default=[])
    g.add_argument("--file-name", action="append", default=[])
    g.add_argument("--process-path", action="append", default=[])
    g.add_argument("--process-name", action="append", default=[])
    g.add_argument("--cmdline", action="append", default=[])
    g.add_argument("--parent-path", action="append", default=[])
    g.add_argument("--ip", action="append", default=[])
    g.add_argument("--domain", action="append", default=[])
    g.add_argument("--url", action="append", default=[])
    g.add_argument("--tag", action="append", default=[], help="behavior tag, e.g. lsass-access")
    g.add_argument("--mitre", action="append", default=[])
    g.add_argument("--from-record", help="case record JSON file ('-' for stdin); verdict fields are ignored")
    g.add_argument("--from-secops", help="google-secops-case-json deduper output JSON")


def _query(args: argparse.Namespace) -> dict:
    q: dict[str, Any] = {}
    if args.from_record:
        q = dict(_load_json(args.from_record))
    if args.from_secops:
        draft, _ = draft_from_dedup(_load_json(args.from_secops))
        for key, value in draft.items():
            q.setdefault(key, value)
    if args.case_id:
        q["case_id"] = args.case_id
    if args.source_system:
        q["source_system"] = args.source_system
    if args.detection or args.provider:
        det = dict(q.get("detection") or {})
        if args.detection:
            det["name"] = args.detection
        if args.provider:
            det["source"] = args.provider
        q["detection"] = det
    devices = list(q.get("devices") or [])
    devices += [{"hostname": h} for h in args.host] + [{"device_id": d} for d in args.device_id]
    if devices:
        q["devices"] = devices
    if args.user:
        q["users"] = list(q.get("users") or []) + args.user
    files = list(q.get("files") or [])
    for h in args.hash:
        kind = {32: "md5", 40: "sha1", 64: "sha256"}.get(len(h.strip()), "sha256")
        files.append({kind: h})
    files += [{"path": p} for p in args.file_path] + [{"name": n} for n in args.file_name]
    if files:
        q["files"] = files
    procs = list(q.get("processes") or [])
    procs += [{"path": p} for p in args.process_path] + [{"name": n} for n in args.process_name]
    procs += [{"command_line": c} for c in args.cmdline]
    procs += [{"parent_path": p} for p in args.parent_path]
    if procs:
        q["processes"] = procs
    net = q.get("network")
    net_list = list(net) if isinstance(net, list) else [
        {"type": t, "value": v} for key, t in (("ips", "ip"), ("domains", "domain"), ("urls", "url"))
        for v in (net or {}).get(key, [])]
    net_list += [{"type": "ip", "value": v} for v in args.ip]
    net_list += [{"type": "domain", "value": v} for v in args.domain]
    net_list += [{"type": "url", "value": v} for v in args.url]
    if net_list:
        q["network"] = net_list
    if args.tag:
        q["behavior_tags"] = list(q.get("behavior_tags") or []) + args.tag
    if args.mitre:
        q["mitre"] = list(q.get("mitre") or []) + args.mitre
    return q


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="case_memory", description="Persistent SOC case memory")
    parser.add_argument("--json", action="store_true", help="print JSON instead of compact text")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("lookup", help="SEARCH_CASE_HISTORY: historical matches for a new alert")
    _add_query_args(p)
    p.add_argument("--limit", type=int)

    p = sub.add_parser("recurring", help="FIND_RECURRING_ALERTS")
    p.add_argument("--min-occurrences", type=int)
    p.add_argument("--level", choices=["exact", "behavioral", "detection"])
    p.add_argument("--text", help="substring of the fingerprint label (detection name, provider, process)")
    p.add_argument("--limit", type=int, default=10)

    p = sub.add_parser("case", help="GET_CASE_DETAILS")
    p.add_argument("--case-id", required=True)
    p.add_argument("--source-system")
    p.add_argument("--fields", help="comma-separated record fields to return")

    p = sub.add_parser("related", help="GET_RELATED_CASES")
    p.add_argument("--case-id", required=True)
    p.add_argument("--source-system")
    p.add_argument("--limit", type=int, default=10)

    for name, help_text in (("frequency", "GET_ALERT_FREQUENCY"), ("verdicts", "GET_HISTORICAL_VERDICTS")):
        p = sub.add_parser(name, help=help_text)
        _add_query_args(p)
        p.add_argument("--fingerprint")
        p.add_argument("--level", choices=["exact", "behavioral", "detection"])

    p = sub.add_parser("update", help="UPDATE_CASE_MEMORY: store a case record (JSON file or '-')")
    p.add_argument("file")
    p.add_argument("--defer", action="store_true", help="queue only; the stop hook persists it after the turn")
    p.add_argument("--allow-shared-alerts", action="store_true", help="permit alert ids already stored on another case")

    sub.add_parser("rebuild", help="REBUILD_MEMORY_INDEX: regenerate all indexes from case records")

    p = sub.add_parser("correct", help="manual verdict correction (history preserved)")
    p.add_argument("--case-id", required=True)
    p.add_argument("--source-system")
    p.add_argument("--reason", required=True)
    p.add_argument("--analyst")
    p.add_argument("--verdict", choices=VERDICTS)
    p.add_argument("--certainty", choices=CERTAINTIES)
    p.add_argument("--confidence", choices=CONFIDENCES)
    p.add_argument("--conclusion")

    p = sub.add_parser("delete", help="delete one case and its index entries")
    p.add_argument("--case-id", required=True)
    p.add_argument("--source-system")
    p.add_argument("--reason")
    p.add_argument("--confirm", action="store_true")

    p = sub.add_parser("prune", help="apply retention (dry run unless --confirm)")
    p.add_argument("--older-than-days", type=int)
    p.add_argument("--confirm", action="store_true")

    p = sub.add_parser("validate", help="integrity validation")
    p.add_argument("--repair", action="store_true")
    p.add_argument("--quick", action="store_true", help="skip per-case index consistency checks")

    sub.add_parser("backup", help="snapshot memory into backups/")
    p = sub.add_parser("restore", help="replace memory from a backup archive")
    p.add_argument("archive")
    p.add_argument("--confirm", action="store_true")

    p = sub.add_parser("export", help="export cases + verdict history as JSONL (.gz supported)")
    p.add_argument("out")
    p.add_argument("--allow-outside-workspace", action="store_true")
    p = sub.add_parser("import", help="import an export file (never overwrites differing records)")
    p.add_argument("file")

    sub.add_parser("drain-inbox", help="persist queued completion records")
    sub.add_parser("status", help="memory status (reads index.json only)")
    sub.add_parser("init", help="create the data directories")

    p = sub.add_parser("extract-secops", help="draft record from google-secops-case-json deduper output")
    p.add_argument("file")
    return parser


def run(args: argparse.Namespace) -> tuple[Any, str | None]:
    """Return (result, text) where text is the compact rendering if one exists."""
    if args.command == "extract-secops":
        draft, notes = draft_from_dedup(_load_json(args.file))
        return {"draft": draft, "notes": notes}, None
    mem = Memory(load_config())
    cmd = args.command
    if cmd == "lookup":
        r = mem.lookup(_query(args), args.limit)
        return r, render.lookup(r)
    if cmd == "recurring":
        r = mem.recurring(args.min_occurrences, args.level, args.text, args.limit)
        return r, render.recurring(r)
    if cmd == "case":
        fields = [f.strip() for f in args.fields.split(",")] if args.fields else None
        return mem.case_details(args.case_id, args.source_system, fields), None
    if cmd == "related":
        r = mem.related(args.case_id, args.source_system, args.limit)
        return r, render.related(r)
    if cmd in ("frequency", "verdicts"):
        q = _query(args)
        only_case = bool(args.case_id) and set(q) <= {"case_id", "source_system"}
        kwargs = dict(query=None if only_case else q, case_id=args.case_id, source_system=args.source_system,
                      fingerprint=args.fingerprint, level=args.level)
        if cmd == "frequency":
            r = mem.frequency(**kwargs)
            return r, render.frequency(r)
        r = mem.verdicts(**kwargs)
        return r, render.verdicts(r)
    if cmd == "update":
        r = mem.update(_load_json(args.file), defer=args.defer, allow_shared_alerts=args.allow_shared_alerts)
        return r, render.update(r)
    if cmd == "rebuild":
        return mem.rebuild(), None
    if cmd == "correct":
        r = mem.correct(args.case_id, args.source_system, args.reason, args.analyst, args.verdict,
                        args.certainty, args.confidence, args.conclusion)
        return r, render.update(r)
    if cmd == "delete":
        if not args.confirm:
            return {"status": "dry_run", "detail": "pass --confirm to delete this case permanently"}, None
        return mem.delete(args.case_id, args.source_system, args.reason), None
    if cmd == "prune":
        return mem.prune(args.older_than_days, args.confirm), None
    if cmd == "validate":
        return mem.validate(repair=args.repair, deep=not args.quick), None
    if cmd == "backup":
        return mem.backup(), None
    if cmd == "restore":
        return mem.restore(Path(args.archive), args.confirm), None
    if cmd == "export":
        return mem.export(Path(args.out), args.allow_outside_workspace), None
    if cmd == "import":
        return mem.import_(Path(args.file)), None
    if cmd == "drain-inbox":
        return mem.drain_inbox(), None
    if cmd == "status":
        return mem.status(), None
    if cmd == "init":
        mem.store.init()
        return {"status": "ok", "data_dir": str(mem.store.root)}, None
    raise AssertionError(cmd)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result, text = run(args)
    except ValidationError as exc:
        print(json.dumps({"status": "invalid", "errors": exc.errors}, indent=1))
        return 2
    except Exception as exc:  # memory problems must never break the investigation
        if args.command in READ_COMMANDS:
            notice = {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"}
            print(json.dumps(notice) if args.json else render.lookup(notice))
            return 0
        print(json.dumps({"status": "error", "error": f"{type(exc).__name__}: {exc}",
                          "detail": "case memory not updated; the investigation itself is unaffected"}))
        return 3
    if args.json or text is None:
        print(json.dumps(result, indent=1, ensure_ascii=False, default=str))
    else:
        print(text)
    if isinstance(result, dict) and result.get("status") in ("rejected", "not_found") and \
            args.command not in READ_COMMANDS:
        return 1
    return 0

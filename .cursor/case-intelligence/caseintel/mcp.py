"""Minimal stdio MCP server (JSON-RPC 2.0, newline-delimited), standard library only.

Memory is opened lazily on the first tool call, so server start costs only the
Python interpreter and these imports.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Callable

from . import __version__, render
from .config import load_config
from .memory import Memory
from .normalize import ValidationError

_ARR = {"type": "array", "items": {"type": "string"}}
_OBJS = {"type": "array", "items": {"type": "object"}}

QUERY_PROPS: dict[str, Any] = {
    "case_id": {"type": "string"},
    "source_system": {"type": "string", "description": "case id namespace, e.g. google-secops"},
    "detection_name": {"type": "string"},
    "detection_source": {"type": "string"},
    "hostnames": _ARR, "users": _ARR, "hashes": _ARR, "file_paths": _ARR, "process_paths": _ARR,
    "command_lines": _ARR, "parent_process_paths": _ARR, "ips": _ARR, "domains": _ARR, "urls": _ARR,
    "behavior_tags": _ARR, "mitre": _ARR,
    "record": {"type": "object", "description": "full case-record-shaped query (verdict fields ignored)"},
}


def _schema(props: dict, required: list[str] | None = None) -> dict:
    out: dict[str, Any] = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        out["required"] = required
    return out


TOOLS = [
    {"name": "SEARCH_CASE_HISTORY",
     "description": "Bounded lookup of prior SOC cases matching a new alert (exact/behavioral/detection "
                    "fingerprints, shared indicators). Historical context only, never current evidence.",
     "inputSchema": _schema(dict(QUERY_PROPS, limit={"type": "integer", "minimum": 1, "maximum": 25}))},
    {"name": "FIND_RECURRING_ALERTS",
     "description": "List alert fingerprints seen repeatedly, with occurrence counts, devices and verdict tallies.",
     "inputSchema": _schema({"min_occurrences": {"type": "integer"},
                             "level": {"enum": ["exact", "behavioral", "detection"]},
                             "text": {"type": "string"}, "limit": {"type": "integer"}})},
    {"name": "GET_CASE_DETAILS",
     "description": "Stored record of one previously investigated case.",
     "inputSchema": _schema({"case_id": {"type": "string"}, "source_system": {"type": "string"},
                             "fields": _ARR}, ["case_id"])},
    {"name": "GET_RELATED_CASES",
     "description": "Cases linked to a stored case by fingerprint, shared indicator or explicit link.",
     "inputSchema": _schema({"case_id": {"type": "string"}, "source_system": {"type": "string"},
                             "limit": {"type": "integer"}}, ["case_id"])},
    {"name": "GET_ALERT_FREQUENCY",
     "description": "Occurrence statistics (count, first/last seen, unique devices/users) per fingerprint level.",
     "inputSchema": _schema(dict(QUERY_PROPS, fingerprint={"type": "string"},
                                 level={"enum": ["exact", "behavioral", "detection"]}))},
    {"name": "GET_HISTORICAL_VERDICTS",
     "description": "Prior verdicts for a case (verdict history) or for an alert's fingerprints; reads only "
                    "small index files.",
     "inputSchema": _schema(dict(QUERY_PROPS, fingerprint={"type": "string"},
                                 level={"enum": ["exact", "behavioral", "detection"]}))},
    {"name": "UPDATE_CASE_MEMORY",
     "description": "Store a case record after an investigation (see the soc-case-memory skill for the schema). "
                    "Only investigation_status=completed records carry a verdict.",
     "inputSchema": _schema({"record": {"type": "object"}, "defer": {"type": "boolean"},
                             "allow_shared_alerts": {"type": "boolean"}}, ["record"])},
    {"name": "REBUILD_MEMORY_INDEX",
     "description": "Regenerate all derived indexes from stored case records.",
     "inputSchema": _schema({})},
]


def to_query(args: dict) -> dict:
    q: dict[str, Any] = dict(args.get("record") or {})
    for key in ("case_id", "source_system"):
        if args.get(key):
            q[key] = args[key]
    if args.get("detection_name") or args.get("detection_source"):
        det = dict(q.get("detection") or {})
        if args.get("detection_name"):
            det["name"] = args["detection_name"]
        if args.get("detection_source"):
            det["source"] = args["detection_source"]
        q["detection"] = det
    if args.get("hostnames"):
        q["devices"] = list(q.get("devices") or []) + [{"hostname": h} for h in args["hostnames"]]
    if args.get("users"):
        q["users"] = list(q.get("users") or []) + list(args["users"])
    files = list(q.get("files") or [])
    for h in args.get("hashes") or []:
        files.append({{32: "md5", 40: "sha1"}.get(len(h.strip()), "sha256"): h})
    files += [{"path": p} for p in args.get("file_paths") or []]
    if files:
        q["files"] = files
    procs = list(q.get("processes") or [])
    procs += [{"path": p} for p in args.get("process_paths") or []]
    procs += [{"command_line": c} for c in args.get("command_lines") or []]
    procs += [{"parent_path": p} for p in args.get("parent_process_paths") or []]
    if procs:
        q["processes"] = procs
    net = q.get("network")
    rows = list(net) if isinstance(net, list) else [
        {"type": t, "value": v} for key, t in (("ips", "ip"), ("domains", "domain"), ("urls", "url"))
        for v in (net or {}).get(key, [])]
    for key, kind in (("ips", "ip"), ("domains", "domain"), ("urls", "url")):
        rows += [{"type": kind, "value": v} for v in args.get(key) or []]
    if rows:
        q["network"] = rows
    for key in ("behavior_tags", "mitre"):
        if args.get(key):
            q[key] = list(q.get(key) or []) + list(args[key])
    return q


class Server:
    def __init__(self) -> None:
        self._memory: Memory | None = None

    @property
    def memory(self) -> Memory:
        if self._memory is None:
            self._memory = Memory(load_config())
        return self._memory

    def call(self, name: str, args: dict) -> tuple[str, bool]:
        handlers: dict[str, Callable[[dict], str]] = {
            "SEARCH_CASE_HISTORY": lambda a: render.lookup(self.memory.lookup(to_query(a), a.get("limit"))),
            "FIND_RECURRING_ALERTS": lambda a: render.recurring(self.memory.recurring(
                a.get("min_occurrences"), a.get("level"), a.get("text"), int(a.get("limit") or 10))),
            "GET_CASE_DETAILS": lambda a: json.dumps(self.memory.case_details(
                a["case_id"], a.get("source_system"), a.get("fields")), ensure_ascii=False),
            "GET_RELATED_CASES": lambda a: render.related(self.memory.related(
                a["case_id"], a.get("source_system"), int(a.get("limit") or 10))),
            "GET_ALERT_FREQUENCY": lambda a: render.frequency(self.memory.frequency(**self._fv(a))),
            "GET_HISTORICAL_VERDICTS": lambda a: render.verdicts(self.memory.verdicts(**self._fv(a))),
            "UPDATE_CASE_MEMORY": lambda a: render.update(self.memory.update(
                a["record"], defer=bool(a.get("defer")), allow_shared_alerts=bool(a.get("allow_shared_alerts")))),
            "REBUILD_MEMORY_INDEX": lambda a: json.dumps(self.memory.rebuild()),
        }
        if name not in handlers:
            return f"unknown tool {name}", True
        try:
            return handlers[name](args), False
        except ValidationError as exc:
            return "invalid record: " + "; ".join(exc.errors), True
        except Exception as exc:  # memory problems must never break the investigation
            if name == "UPDATE_CASE_MEMORY" or name == "REBUILD_MEMORY_INDEX":
                return f"case memory not updated ({type(exc).__name__}: {exc}); the investigation is unaffected", True
            return f"case memory unavailable ({type(exc).__name__}: {exc}); continue without historical context", False

    @staticmethod
    def _fv(a: dict) -> dict:
        q = to_query(a)
        only_case = bool(a.get("case_id")) and set(q) <= {"case_id", "source_system"}
        return dict(query=None if only_case else q, case_id=a.get("case_id"), source_system=a.get("source_system"),
                    fingerprint=a.get("fingerprint"), level=a.get("level"))

    def handle(self, msg: dict) -> dict | None:
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:
            return None
        params = msg.get("params") or {}
        if method == "initialize":
            result: Any = {
                "protocolVersion": params.get("protocolVersion") or "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "soc-case-memory", "version": __version__},
                "instructions": "Persistent SOC case memory. Results are historical context, never current evidence.",
            }
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            text, is_error = self.call(params.get("name", ""), params.get("arguments") or {})
            result = {"content": [{"type": "text", "text": text}], "isError": is_error}
        elif method == "ping":
            result = {}
        else:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve() -> int:
    server = Server()
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply: dict | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            reply = server.handle(msg) if isinstance(msg, dict) else None
        if reply is not None:
            sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0

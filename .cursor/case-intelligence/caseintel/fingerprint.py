"""Deterministic alert fingerprints and artifact sets.

Three levels:
  exact       detection + device identity + exact activity artifacts
  behavioral  detection + generalized activity artifacts (no device, user, time)
  detection   detection provider + detection name only

exact and behavioral need at least one activity artifact (hash, path, command
line, network indicator or behavior tag), so a matching detection name alone
can never produce an exact or behavioral match.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .normalize import (
    cmdline_template,
    generalize_path,
    host_identity,
    norm_cmdline,
    norm_name,
    norm_path,
    url_template,
)

LEVELS = ("exact", "behavioral", "detection")

ACTIVITY_KINDS = (
    "sha256", "sha1", "md5", "file_path", "file_name", "process_path", "process_name",
    "parent_path", "cmdline", "ip", "domain", "url", "tag",
)


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def detection_key(rec: dict) -> str | None:
    det = rec.get("detection") or {}
    if not det.get("name"):
        return None
    return f"{norm_name(det.get('source') or '')}|{norm_name(det['name'])}"


def device_identities(rec: dict) -> list[str]:
    out = set()
    for dev in rec.get("devices") or []:
        if dev.get("device_id"):
            out.add("id:" + dev["device_id"].strip().lower())
        elif dev.get("hostname"):
            out.add("host:" + host_identity(dev["hostname"]))
    return sorted(out)


def artifacts(rec: dict, generalize: bool, include_mitre: bool = False) -> set[str]:
    """Activity artifacts as 'kind:value' strings."""
    path_fn = (lambda p: generalize_path(norm_path(p))) if generalize else norm_path
    cmd_fn = (lambda c: cmdline_template(norm_cmdline(c))) if generalize else norm_cmdline
    url_fn = url_template if generalize else (lambda u: u)
    out: set[str] = set()
    for item in rec.get("files") or []:
        for kind in ("sha256", "sha1", "md5"):
            if item.get(kind):
                out.add(f"{kind}:{item[kind]}")
        if item.get("path"):
            out.add("file_path:" + path_fn(item["path"]))
        elif item.get("name"):
            out.add("file_name:" + item["name"].casefold())
    for proc in rec.get("processes") or []:
        for kind in ("sha256", "sha1", "md5"):
            if proc.get(kind):
                out.add(f"{kind}:{proc[kind]}")
        if proc.get("path"):
            out.add("process_path:" + path_fn(proc["path"]))
        elif proc.get("name"):
            out.add("process_name:" + proc["name"].casefold())
        if proc.get("parent_path"):
            out.add("parent_path:" + path_fn(proc["parent_path"]))
        if proc.get("command_line"):
            out.add("cmdline:" + cmd_fn(proc["command_line"]))
    for ind in rec.get("network") or []:
        value = url_fn(ind["value"]) if ind["type"] == "url" else ind["value"]
        out.add(f"{ind['type']}:{value}")
    for tag in rec.get("behavior_tags") or []:
        out.add("tag:" + tag)
    if include_mitre:
        for technique in rec.get("mitre") or []:
            out.add("mitre:" + technique)
    return out


def _descriptor(rec: dict) -> str:
    for proc in rec.get("processes") or []:
        if proc.get("name"):
            return proc["name"]
    for item in rec.get("files") or []:
        if item.get("sha256"):
            return "sha256:" + item["sha256"][:12]
        if item.get("name"):
            return item["name"]
    for ind in rec.get("network") or []:
        return ind["value"]
    tags = rec.get("behavior_tags") or []
    return tags[0] if tags else "activity"


def fingerprints(rec: dict) -> dict[str, Any]:
    det = detection_key(rec) or "|"
    det_info = rec.get("detection") or {}
    det_label = f"{det_info.get('source') or '?'} :: {det_info.get('name') or '(no detection name)'}"
    out: dict[str, Any] = {"exact": None, "behavioral": None, "detection": None, "labels": {}}
    if detection_key(rec):
        out["detection"] = _digest("d|" + det)
        out["labels"]["detection"] = det_label
    behavioral = artifacts(rec, generalize=True)
    if behavioral:
        out["behavioral"] = _digest("b|" + det + "|" + "\n".join(sorted(behavioral)))
        out["labels"]["behavioral"] = f"{det_label} | {_descriptor(rec)}"
    exact = artifacts(rec, generalize=False)
    if exact:
        devices = device_identities(rec)
        out["exact"] = _digest("x|" + det + "|" + ",".join(devices) + "|" + "\n".join(sorted(exact)))
        hosts = ",".join(d.split(":", 1)[1] for d in devices) or "no device"
        out["labels"]["exact"] = f"{out['labels']['behavioral']} @ {hosts}"
    return out


def index_entities(rec: dict) -> set[tuple[str, str]]:
    """(type, value) pairs for the inverted entity index."""
    out: set[tuple[str, str]] = set()
    for item in rec.get("files") or []:
        for kind in ("sha256", "sha1", "md5"):
            if item.get(kind):
                out.add((kind, item[kind]))
        if item.get("path"):
            out.add(("file_path", norm_path(item["path"])))
        if item.get("name"):
            out.add(("file_name", item["name"].casefold()))
    for proc in rec.get("processes") or []:
        for kind in ("sha256", "sha1", "md5"):
            if proc.get(kind):
                out.add((kind, proc[kind]))
        if proc.get("path"):
            out.add(("process_path", norm_path(proc["path"])))
    for ind in rec.get("network") or []:
        out.add((ind["type"], ind["value"]))
    for dev in rec.get("devices") or []:
        if dev.get("hostname"):
            out.add(("hostname", host_identity(dev["hostname"])))
        if dev.get("device_id"):
            out.add(("device_id", dev["device_id"].strip().lower()))
    for user in rec.get("users") or []:
        out.add(("user", user))
    for alert_id in (rec.get("detection") or {}).get("alert_ids") or []:
        out.add(("alert_id", alert_id))
    return out


ENTITY_WEIGHTS = {
    "sha256": 40, "sha1": 40, "md5": 35, "url": 30, "domain": 25, "ip": 20,
    "file_path": 15, "process_path": 10, "file_name": 8, "device_id": 12,
    "hostname": 10, "user": 6, "alert_id": 50, "related_case": 30,
}
CONTEXT_ENTITY_TYPES = ("hostname", "device_id", "user", "alert_id", "related_case")

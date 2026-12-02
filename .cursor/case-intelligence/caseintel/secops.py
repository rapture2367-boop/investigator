"""Build a lookup query / draft case record from google-secops-case-json deduper output.

Only values present in the deduped case are used. The draft never contains a
verdict; the analyst or agent adds verdict, certainty and evidence once the
investigation is complete.
"""

from __future__ import annotations

from typing import Any, Callable

from .normalize import norm_domain, norm_hash, norm_hostname, norm_ip, norm_url

SOURCE_SYSTEM = "google-secops"


def _ok(fn: Callable[[str], Any], value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        fn(value)
        return True
    except ValueError:
        return False


def _facts(event: dict) -> dict[str, list]:
    out: dict[str, list] = {}
    for fact in event.get("facts") or []:
        for path in fact.get("udm_paths") or []:
            out.setdefault(path, [])
            if fact.get("value") not in out[path]:
                out[path].append(fact.get("value"))
    return out


def draft_from_dedup(dedup: dict) -> tuple[dict, list[str]]:
    if not isinstance(dedup, dict) or not dedup.get("ok") or not isinstance(dedup.get("case"), dict):
        raise ValueError("expected google-secops-case-json deduper output (run dedupe_secops_case.py first)")
    notes: list[str] = []
    case = dedup["case"]
    draft: dict[str, Any] = {"case_id": str(case.get("id")), "source_system": SOURCE_SYSTEM,
                             "investigation_status": "incomplete"}
    alerts = dedup.get("alerts") or []
    rule_names = []
    for event in dedup.get("events") or []:
        rule_names.extend(v for v in _facts(event).get("detection.rule_name", []) if isinstance(v, str))
    if alerts:
        first = alerts[0]
        detection: dict[str, Any] = {"name": first.get("name") or (rule_names[0] if rule_names else None)}
        source = first.get("device_product") or first.get("rule_generator")
        if source:
            detection["source"] = source
        ids = [a.get("identifier") or a.get("siem_alert_id") for a in alerts]
        detection["alert_ids"] = sorted({str(i) for i in ids if i})
        draft["detection"] = {k: v for k, v in detection.items() if v}
        names = {a.get("name") for a in alerts if a.get("name")}
        if len(names) > 1:
            notes.append(f"case has {len(names)} alert names; draft uses the first ({first.get('name')!r})")
    elif case.get("title"):
        draft["detection"] = {"name": case["title"]}
        notes.append("no alert cards; detection name taken from the case title")

    devices, users, files, procs = [], [], [], []
    network: dict[str, list] = {"ips": [], "domains": [], "urls": []}

    def add(lst: list, value: Any) -> None:
        if value not in lst:
            lst.append(value)

    for ent in dedup.get("entities") or []:
        etype, ident = str(ent.get("type") or "").upper(), ent.get("identifier")
        if not isinstance(ident, str):
            continue
        if etype == "HOSTNAME" and _ok(norm_hostname, ident):
            add(devices, {"hostname": ident})
        elif etype == "ADDRESS" and _ok(norm_ip, ident):
            add(network["ips"], ident)
        elif etype == "DOMAIN" and _ok(norm_domain, ident):
            add(network["domains"], ident)
        elif etype in ("DESTINATIONURL", "URL") and _ok(norm_url, ident):
            add(network["urls"], ident)
        elif etype == "FILEHASH" and _ok(norm_hash, ident):
            kind, digest = norm_hash(ident)
            add(files, {kind: digest})
        elif etype == "FILENAME":
            add(files, {"path": ident} if ("\\" in ident or "/" in ident) else {"name": ident})
        elif etype == "PROCESS":
            add(procs, {"path": ident} if ("\\" in ident or "/" in ident) else {"name": ident})
        elif etype in ("USERUNIQNAME", "USER"):
            add(users, ident)

    for event in dedup.get("events") or []:
        f = _facts(event)
        child = "target.process" if any(k.startswith("target.process") for k in f) else "principal.process"
        proc: dict[str, Any] = {}
        for src, dst in (("file.full_path", "path"), ("command_line", "command_line"), ("file.sha256", "sha256"),
                         ("file.md5", "md5"), ("file.sha1", "sha1")):
            vals = [v for v in f.get(f"{child}.{src}", []) if isinstance(v, str)]
            if vals and (dst not in ("sha256", "md5", "sha1") or _ok(norm_hash, vals[0])):
                proc[dst] = vals[0]
        if child == "target.process":
            for src, dst in (("file.full_path", "parent_path"), ("command_line", "parent_command_line")):
                vals = [v for v in f.get(f"principal.process.{src}", []) if isinstance(v, str)]
                if vals:
                    proc[dst] = vals[0]
        if proc:
            add(procs, proc)
        for algo in ("sha256", "md5", "sha1"):
            for v in f.get(f"target.file.{algo}", []):
                if _ok(norm_hash, v):
                    add(files, {algo: v.lower()})
        for v in f.get("target.file.full_path", []):
            if isinstance(v, str):
                add(files, {"path": v})
        for path in ("principal.hostname", "principal.asset.hostname"):
            for v in f.get(path, []):
                if _ok(norm_hostname, v):
                    add(devices, {"hostname": v})
        for v in f.get("target.ip", []):
            if _ok(norm_ip, v):
                add(network["ips"], v)
        for v in f.get("target.url", []):
            if _ok(norm_url, v):
                add(network["urls"], v)
        for v in f.get("network.dns.questions.name", []):
            if _ok(norm_domain, v):
                add(network["domains"], v)
        for path in ("principal.user.userid", "target.user.userid"):
            for v in f.get(path, []):
                if isinstance(v, str):
                    add(users, v)

    if devices:
        draft["devices"] = devices
    if users:
        draft["users"] = users
    if files:
        draft["files"] = files
    if procs:
        draft["processes"] = procs
    net = {k: v for k, v in network.items() if v}
    if net:
        draft["network"] = net
    notes.append("draft has no verdict: set investigation_status, verdict, certainty and evidence when complete")
    return draft, notes

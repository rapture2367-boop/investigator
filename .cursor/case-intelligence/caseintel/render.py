"""Compact text rendering. Output is what enters the agent's context, so it is terse and bounded."""

from __future__ import annotations

from typing import Any


def _short(value: Any, limit: int = 120) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _verdict(v: Any, c: Any) -> str:
    if not v:
        return "no-verdict"
    return f"{v}/{c}" if c else str(v)


def _date(d: Any) -> str:
    return str(d)[:10] if d else "?"


def _tally(verdicts: dict | None) -> str:
    return " ".join(f"{k}={v}" for k, v in (verdicts or {}).items()) or "none"


def _recurrence_lines(rows: list[dict]) -> list[str]:
    out = []
    for r in rows:
        out.append(
            f"  - {r['level']}: {_short(r.get('label'), 100)} -- {r.get('occurrences')}x, "
            f"{r.get('unique_devices')} device(s), {r.get('unique_users')} user(s), "
            f"{_date(r.get('first_seen'))}..{_date(r.get('last_seen'))}, verdicts {_tally(r.get('verdicts'))}"
        )
    return out


def _via(reasons: list[str]) -> str:
    fps = [r.split()[0] for r in reasons if r.endswith(" fingerprint")]
    shared = [r[len("shared "):] for r in reasons if r.startswith("shared ")]
    other = [r for r in reasons if not r.endswith(" fingerprint") and not r.startswith("shared ")]
    parts = other + ([" + ".join(fps) + " fingerprint"] if fps else [])
    if shared:
        more = f" +{len(shared) - 3}" if len(shared) > 3 else ""
        parts.append("shared " + ",".join(shared[:3]) + more)
    return "; ".join(parts)


def lookup(result: dict) -> str:
    status = result.get("status")
    if status == "unavailable":
        return (f"case memory unavailable ({result.get('reason')}); "
                "continue the investigation without historical context.")
    stats = result.get("stats") or {}
    timing = f"{stats.get('elapsed_ms', '?')} ms, {stats.get('files_read', '?')} file(s) read"
    if status == "empty":
        return f"case memory is empty ({timing}); continue with current evidence."
    if status == "no_match":
        return f"case memory: no prior cases match ({timing}); continue with current evidence."
    lines = [result["notice"], f"case memory: {len(result['matches'])} match(es) ({timing})"]
    for i, m in enumerate(result["matches"], 1):
        hosts = ",".join(m.get("devices") or []) or "-"
        lines.append(
            f"{i}. [{m['match']}] case {m['case_id']} ({m['source_system']}) {_date(m.get('date'))} "
            f"{_verdict(m.get('verdict'), m.get('certainty'))} | det: {_short(m.get('detection') or '-', 80)} "
            f"| hosts: {_short(hosts, 60)} | via: {_via(m['reasons'])}"
        )
        if m.get("current_lacks_attributes"):
            lines[-1] += f" (current alert lacks {m['current_lacks_attributes']} attribute(s) of this case)"
        if m.get("flag") == "REASSESS_CHANGED_EVIDENCE":
            items = m.get("new_in_current", [])
            new = ", ".join(_short(x, 70) for x in items[:5]) + (f" +{len(items) - 5} more" if len(items) > 5 else "")
            lines.append(f"   REASSESS: new vs this prior benign case: {new}; "
                         f"{m.get('missing_in_current', 0)} prior artifact(s) absent now")
        elif m.get("flag") == "PRIOR_MALICIOUS":
            lines.append("   PRIOR_MALICIOUS: investigate whether the same activity is present now")
    if result.get("recurrence"):
        lines.append("recurrence:")
        lines.extend(_recurrence_lines(result["recurrence"]))
    for flag in result.get("flags") or []:
        lines.append(f"flag: {flag}")
    if stats.get("truncated"):
        lines.append("note: lookup hit its time budget; results may be partial")
    for warning in (result.get("warnings") or [])[:5]:
        lines.append(f"warning: {warning}")
    return "\n".join(lines)


def update(result: dict) -> str:
    status = result.get("status")
    head = f"case memory {status}: case {result.get('case_id')}"
    if status in ("created", "updated"):
        head += f" rev {result.get('revision')}"
    lines = [head]
    if result.get("detail"):
        lines.append(f"  {result['detail']}")
    for error in result.get("errors") or []:
        lines.append(f"  error: {error}")
    if result.get("verdict_change"):
        vc = result["verdict_change"]
        lines.append(f"  verdict changed {vc['from']} -> {vc['to']} ({vc['detail']})")
    if result.get("recurrence"):
        lines.append("  recurrence:")
        lines.extend("  " + line for line in _recurrence_lines(result["recurrence"]))
    for rel in result.get("related") or []:
        lines.append(f"  linked: case {rel['case_id']} ({rel['match']})")
    for warning in result.get("warnings") or []:
        lines.append(f"  warning: {warning}")
    return "\n".join(lines)


def recurring(result: dict) -> str:
    rows = result.get("recurring") or []
    if not rows:
        return "case memory: no recurring alerts recorded."
    lines = [result["notice"], f"recurring alerts ({len(rows)} of {result.get('total')}):"]
    lines.extend(_recurrence_lines(rows))
    return "\n".join(lines)


def frequency(result: dict) -> str:
    rows = result.get("frequency") or []
    if not rows:
        return "case memory: no occurrences recorded for this alert."
    return "\n".join([result["notice"], "alert frequency:"] + _recurrence_lines(rows))


def verdicts(result: dict) -> str:
    if result.get("status") in ("not_found", "no_match"):
        return "case memory: no historical verdicts recorded."
    lines = [result["notice"]]
    if "events" in result:
        lines.append(f"verdict history for case {result['case_id']}:")
        for e in result["events"]:
            prev = e.get("previous") or {}
            change = f" (was {_verdict(prev.get('verdict'), prev.get('certainty'))})" if prev.get("verdict") else ""
            reason = f" reason: {_short(e['reason'], 100)}" if e.get("reason") else ""
            lines.append(f"  rev {e.get('rev')} {_date(e.get('at'))} {e.get('op')}: "
                         f"{_verdict(e.get('verdict'), e.get('certainty'))}{change}{reason}")
        return "\n".join(lines)
    for g in result.get("groups") or []:
        name = g.get("level") and f"{g['level']} fingerprint {_short(g.get('label'), 80)}" or g.get("entity")
        lines.append(f"- {name}: {g['occurrences']} case(s), verdicts {_tally(g.get('verdicts'))}")
        for r in g.get("recent", [])[:5]:
            verdict = _verdict(r.get("verdict"), r.get("certainty"))
            lines.append(f"    case {r['case_id']} {_date(r.get('date'))} {verdict}")
    return "\n".join(lines)


def related(result: dict) -> str:
    if result.get("status") != "ok":
        return f"case memory: case {result.get('case_id')} not found."
    rows = result.get("related") or []
    if not rows:
        return f"case memory: no related cases for {result['case_id']}."
    lines = [result["notice"], f"cases related to {result['case_id']}:"]
    for r in rows:
        lines.append(f"  [{r['match']}] case {r['case_id']} {_date(r.get('date'))} "
                     f"{_verdict(r.get('verdict'), r.get('certainty'))} via {', '.join(r['reasons'])}")
    return "\n".join(lines)

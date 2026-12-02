"""Validate and normalize case records and lookup queries.

Values are kept as provided (trimmed, secrets redacted). Normalized forms are
derived only for matching. Nothing absent from the input is filled in, except
a file name taken from a path the caller supplied.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from .redact import redact

VERDICTS = ("malicious", "suspicious", "benign", "false_positive", "inconclusive")
CERTAINTIES = ("confirmed", "likely", "possible", "inconclusive")
CONFIDENCES = ("high", "medium", "low")
STATUSES = ("completed", "incomplete")
BENIGN_VERDICTS = ("benign", "false_positive")
MALICIOUS_VERDICTS = ("malicious", "suspicious")

RECORD_KEYS = {
    "case_id", "source_system", "investigation_status", "investigation_date",
    "detection", "devices", "device", "users", "files", "processes", "network",
    "mitre", "behavior_tags", "verdict", "certainty", "confidence",
    "evidence_supporting", "evidence_contradicting", "analyst_conclusion",
    "related_case_ids", "analyst", "schema_version",
}
DETECTION_KEYS = {"name", "source", "rule_id", "alert_ids", "severity"}
DEVICE_KEYS = {"hostname", "device_id", "os"}
FILE_KEYS = {"name", "path", "sha256", "sha1", "md5"}
PROCESS_KEYS = {
    "name", "path", "command_line", "sha256", "sha1", "md5",
    "parent_name", "parent_path", "parent_command_line",
}
NETWORK_TYPES = ("ip", "domain", "url")
NETWORK_KEYS = {"type", "value", "direction", "port"}

_HEX = re.compile(r"^[0-9a-f]+$")
_HASH_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_HOST = re.compile(r"^[a-z0-9_]([a-z0-9_.$-]{0,253})$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,62})\.)+[a-z0-9-]{2,63}$")
_MITRE = re.compile(r"^(T|TA)\d{4}(\.\d{3})?$")
_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?")
_LONG_HEX = re.compile(r"\b[0-9a-f]{8,}\b")
_LONG_NUM = re.compile(r"\d{3,}")
_B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_WIN_USER = re.compile(r"(?i)([a-z]:\\users\\)[^\\]+")
_POSIX_USER = re.compile(r"(/(?:home|users)/)[^/]+", re.I)
_WS = re.compile(r"\s+")
_TAG = re.compile(r"^[a-z0-9][a-z0-9._:/-]{0,63}$")


class ValidationError(Exception):
    def __init__(self, errors: list[str]) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors


# --------------------------------------------------------------------------- values


def norm_hash(value: str) -> tuple[str, str]:
    text = value.strip().lower()
    if not _HEX.match(text) or len(text) not in _HASH_LEN:
        raise ValueError(f"not an MD5/SHA1/SHA256 hex digest: {value!r}")
    return _HASH_LEN[len(text)], text


def norm_hostname(value: str) -> str:
    text = value.strip().lower().rstrip(".")
    if not text or not _HOST.match(text):
        raise ValueError(f"invalid hostname: {value!r}")
    return text


def host_identity(hostname: str) -> str:
    """Device identity for matching: lowercase short name (FQDN and short name are one device)."""
    text = hostname.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(text)
        return text
    except ValueError:
        return text.split(".", 1)[0]


def norm_ip(value: str) -> str:
    text = value.strip().strip("[]")
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {value!r}") from exc


def norm_domain(value: str) -> str:
    text = value.strip().lower().rstrip(".")
    if text.startswith("*."):
        text = text[2:]
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid domain: {value!r}") from exc
    if not _DOMAIN.match(text):
        raise ValueError(f"invalid domain: {value!r}")
    return text


def norm_url(value: str) -> str:
    text = value.strip()
    parts = urlsplit(text if "://" in text else "http://" + text)
    if not parts.hostname:
        raise ValueError(f"invalid URL: {value!r}")
    netloc = parts.hostname.lower()
    if parts.port:
        netloc += f":{parts.port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))


def url_template(url: str) -> str:
    parts = urlsplit(url)
    path = _LONG_NUM.sub("<n>", _LONG_HEX.sub("<hex>", _GUID.sub("<guid>", parts.path.lower())))
    return f"{parts.scheme}://{parts.netloc}{path}"


def _is_windows_path(text: str) -> bool:
    return "\\" in text or bool(re.match(r"^[a-zA-Z]:", text))


def norm_path(value: str) -> str:
    text = value.strip().strip("\"'")
    if _is_windows_path(text):
        text = text.replace("/", "\\").lower()
        if text.startswith("\\\\?\\"):
            text = text[4:]
        unc = text.startswith("\\\\")
        body = re.sub(r"\\{2,}", r"\\", text[2:] if unc else text)
        text = "\\\\" + body if unc else body
    else:
        text = re.sub(r"/{2,}", "/", text)
    return text


def generalize_path(path: str) -> str:
    text = _WIN_USER.sub(r"\1<user>", path)
    text = _POSIX_USER.sub(r"\1<user>", text)
    text = _GUID.sub("<guid>", text.lower() if _is_windows_path(text) else text)
    text = _LONG_HEX.sub("<hex>", text)
    return _LONG_NUM.sub("<n>", text)


def basename(path: str) -> str:
    return re.split(r"[\\/]", path.rstrip("\\/"))[-1]


def norm_cmdline(value: str) -> str:
    return _WS.sub(" ", value.strip()).lower()


def cmdline_template(cmdline: str) -> str:
    text = _B64.sub("<b64>", cmdline)
    text = text.lower()
    text = _WIN_USER.sub(r"\1<user>", text)
    text = _POSIX_USER.sub(r"\1<user>", text)
    text = _GUID.sub("<guid>", text)
    text = _LONG_HEX.sub("<hex>", text)
    return _LONG_NUM.sub("<n>", text)


def norm_name(value: str) -> str:
    return _WS.sub(" ", value.strip()).casefold()


def norm_mitre(value: str) -> str:
    text = value.strip().upper()
    if not _MITRE.match(text):
        raise ValueError(f"invalid MITRE ATT&CK id: {value!r}")
    return text


def norm_tag(value: str) -> str:
    text = _WS.sub("-", value.strip().lower())
    if not _TAG.match(text):
        raise ValueError(f"invalid behavior tag: {value!r}")
    return text


def parse_date(value: Any) -> str:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        seconds = value / 1000.0 if value > 10**11 else float(value)
        moment = datetime.fromtimestamp(seconds, tz=timezone.utc)
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z") or text.endswith("z"):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"invalid date: {value!r} (use ISO 8601)") from exc
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
    else:
        raise ValueError(f"invalid date: {value!r}")
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def user_token(value: str, mode: str, salt: bytes) -> str | None:
    text = value.strip().casefold()
    if not text:
        return None
    if mode == "omit":
        return None
    if mode == "plain":
        return text
    if text.startswith("u:") and len(text) == 18 and _HEX.match(text[2:]):
        return text
    return "u:" + hmac.new(salt, text.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


# --------------------------------------------------------------------------- records


class _Ctx:
    def __init__(self, limits: dict, privacy: dict, salt: bytes, lenient: bool) -> None:
        self.limits = limits
        self.privacy = privacy
        self.salt = salt
        self.lenient = lenient
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.redactions = 0

    def problem(self, message: str) -> None:
        (self.warnings if self.lenient else self.errors).append(message)

    def text(self, value: Any, where: str, max_chars: int | None = None) -> str | None:
        if value is None:
            return None
        if not isinstance(value, (str, int, float)) or isinstance(value, bool):
            self.problem(f"{where}: expected a string")
            return None
        text = str(value).strip()
        if not text:
            return None
        if self.privacy.get("redact_secrets", True):
            text, count = redact(text)
            if count:
                self.redactions += count
        limit = max_chars or self.limits["max_text_chars"]
        if len(text) > limit:
            self.warnings.append(f"{where}: truncated to {limit} characters")
            text = text[:limit] + " [truncated]"
        return text

    def items(self, value: Any, where: str) -> list:
        if value is None:
            return []
        if not isinstance(value, list):
            value = [value]
        limit = self.limits["max_list_items"]
        if len(value) > limit:
            self.warnings.append(f"{where}: kept the first {limit} of {len(value)} items")
            value = value[:limit]
        return value

    def apply(self, fn: Callable[[str], Any], value: Any, where: str) -> Any:
        if not isinstance(value, str) or not value.strip():
            self.problem(f"{where}: expected a non-empty string")
            return None
        try:
            return fn(value)
        except ValueError as exc:
            self.problem(f"{where}: {exc}")
            return None

    def unknown(self, obj: dict, allowed: set, where: str) -> None:
        extra = sorted(set(obj) - allowed)
        if extra:
            self.problem(f"{where}: unknown field(s) {extra}; allowed {sorted(allowed)}")


def _dedupe(rows: list) -> list:
    seen: set = set()
    out = []
    for row in rows:
        key = repr(sorted(row.items())) if isinstance(row, dict) else row
        if key not in seen:
            seen.add(key)
            out.append(row)
    return out


def _hashes_into(ctx: _Ctx, src: dict, dst: dict, where: str) -> None:
    for field in ("sha256", "sha1", "md5"):
        if src.get(field) in (None, ""):
            continue
        result = ctx.apply(norm_hash, src[field], f"{where}.{field}")
        if result is None:
            continue
        kind, digest = result
        if kind != field:
            ctx.problem(f"{where}.{field}: value is a {kind} digest")
            continue
        dst[field] = digest


def _detection(ctx: _Ctx, raw: Any) -> dict | None:
    if raw is None:
        return None
    if isinstance(raw, str):
        raw = {"name": raw}
    if not isinstance(raw, dict):
        ctx.problem("detection: expected an object")
        return None
    ctx.unknown(raw, DETECTION_KEYS, "detection")
    out: dict[str, Any] = {}
    for field in ("name", "source", "rule_id", "severity"):
        value = ctx.text(raw.get(field), f"detection.{field}", 300)
        if value:
            out[field] = value
    raw_ids = ctx.items(raw.get("alert_ids"), "detection.alert_ids")
    alert_ids = sorted({a for a in (ctx.text(v, "detection.alert_ids", 200) for v in raw_ids) if a})
    if alert_ids:
        out["alert_ids"] = alert_ids
    return out or None


def _devices(ctx: _Ctx, raw: dict) -> list[dict]:
    rows = ctx.items(raw.get("devices"), "devices")
    if raw.get("device") is not None:
        rows = [raw["device"]] + rows
    out = []
    for i, row in enumerate(rows):
        where = f"devices[{i}]"
        if isinstance(row, str):
            row = {"hostname": row}
        if not isinstance(row, dict):
            ctx.problem(f"{where}: expected an object or hostname string")
            continue
        ctx.unknown(row, DEVICE_KEYS, where)
        dev: dict[str, Any] = {}
        if row.get("hostname"):
            if ctx.apply(norm_hostname, row["hostname"], f"{where}.hostname"):
                dev["hostname"] = row["hostname"].strip().rstrip(".")
        for field in ("device_id", "os"):
            value = ctx.text(row.get(field), f"{where}.{field}", 200)
            if value:
                dev[field] = value
        if dev:
            out.append(dev)
    return _dedupe(out)


def _files(ctx: _Ctx, raw: dict) -> list[dict]:
    out = []
    for i, row in enumerate(ctx.items(raw.get("files"), "files")):
        where = f"files[{i}]"
        if not isinstance(row, dict):
            ctx.problem(f"{where}: expected an object")
            continue
        ctx.unknown(row, FILE_KEYS, where)
        item: dict[str, Any] = {}
        path = ctx.text(row.get("path"), f"{where}.path", 1000)
        if path:
            item["path"] = path
        name = ctx.text(row.get("name"), f"{where}.name", 300)
        if name:
            item["name"] = name
        elif path:
            item["name"] = basename(path)
        _hashes_into(ctx, row, item, where)
        if item:
            out.append(item)
    return _dedupe(out)


def _processes(ctx: _Ctx, raw: dict) -> list[dict]:
    out = []
    cmd_limit = ctx.limits["max_command_line_chars"]
    for i, row in enumerate(ctx.items(raw.get("processes"), "processes")):
        where = f"processes[{i}]"
        if not isinstance(row, dict):
            ctx.problem(f"{where}: expected an object")
            continue
        ctx.unknown(row, PROCESS_KEYS, where)
        item: dict[str, Any] = {}
        for field in ("path", "parent_path"):
            value = ctx.text(row.get(field), f"{where}.{field}", 1000)
            if value:
                item[field] = value
        for field in ("command_line", "parent_command_line"):
            value = ctx.text(row.get(field), f"{where}.{field}", cmd_limit)
            if value:
                item[field] = value
        for field, source in (("name", "path"), ("parent_name", "parent_path")):
            value = ctx.text(row.get(field), f"{where}.{field}", 300)
            if value:
                item[field] = value
            elif item.get(source):
                item[field] = basename(item[source])
        _hashes_into(ctx, row, item, where)
        if item:
            out.append(item)
    return _dedupe(out)


def _network(ctx: _Ctx, raw: dict) -> list[dict]:
    value = raw.get("network")
    rows: list = []
    if isinstance(value, dict):
        for key, kind in (("ips", "ip"), ("domains", "domain"), ("urls", "url")):
            for item in ctx.items(value.get(key), f"network.{key}"):
                rows.append({"type": kind, "value": item})
        extra = set(value) - {"ips", "domains", "urls"}
        if extra:
            ctx.problem(f"network: unknown field(s) {sorted(extra)}; use ips, domains, urls or a list of indicators")
    elif value is not None:
        rows = ctx.items(value, "network")
    out = []
    norm = {"ip": norm_ip, "domain": norm_domain, "url": norm_url}
    for i, row in enumerate(rows):
        where = f"network[{i}]"
        if not isinstance(row, dict):
            ctx.problem(f"{where}: expected an object with type and value")
            continue
        ctx.unknown(row, NETWORK_KEYS, where)
        kind = row.get("type")
        if kind not in NETWORK_TYPES:
            ctx.problem(f"{where}.type: must be one of {list(NETWORK_TYPES)}")
            continue
        raw_value = row.get("value")
        if kind == "url" and isinstance(raw_value, str):
            raw_value = ctx.text(raw_value, f"{where}.value", 1000)
        normalized = ctx.apply(norm[kind], raw_value, f"{where}.value")
        if normalized is None:
            continue
        item: dict[str, Any] = {"type": kind, "value": normalized}
        if row.get("direction") in ("inbound", "outbound", "lateral"):
            item["direction"] = row["direction"]
        elif row.get("direction") is not None:
            ctx.problem(f"{where}.direction: must be inbound, outbound or lateral")
        port = row.get("port")
        if port is not None:
            if isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536:
                item["port"] = port
            else:
                ctx.problem(f"{where}.port: must be an integer 1-65535")
        out.append(item)
    return _dedupe(out)


def _string_list(ctx: _Ctx, raw: Any, where: str, fn: Callable[[str], str] | None = None,
                 max_items: int | None = None, max_chars: int | None = None) -> list[str]:
    rows = ctx.items(raw, where)
    if max_items is not None and len(rows) > max_items:
        ctx.warnings.append(f"{where}: kept the first {max_items} of {len(rows)} items")
        rows = rows[:max_items]
    out = []
    for i, value in enumerate(rows):
        if fn is not None:
            result = ctx.apply(fn, value, f"{where}[{i}]")
        else:
            result = ctx.text(value, f"{where}[{i}]", max_chars)
        if result and result not in out:
            out.append(result)
    return out


def _enum(ctx: _Ctx, raw: dict, field: str, allowed: tuple) -> str | None:
    value = raw.get(field)
    if value is None or value == "":
        return None
    text = str(value).strip().lower().replace(" ", "_").replace("-", "_")
    if text not in allowed:
        ctx.problem(f"{field}: must be one of {list(allowed)} (got {value!r})")
        return None
    return text


def normalize_record(raw: Any, limits: dict, privacy: dict, salt: bytes,
                     lenient: bool = False) -> tuple[dict, list[str]]:
    """Return (record, warnings). Strict mode raises ValidationError.

    Lenient mode is for lookup queries: bad values become warnings and verdict
    fields are dropped so a query never carries a verdict.
    """
    ctx = _Ctx(limits, privacy, salt, lenient)
    if not isinstance(raw, dict):
        raise ValidationError(["record must be a JSON object"])
    ctx.unknown(raw, RECORD_KEYS, "record")

    rec: dict[str, Any] = {}
    case_id = ctx.text(raw.get("case_id"), "case_id", 200)
    if case_id:
        rec["case_id"] = case_id
    elif not lenient:
        ctx.errors.append("case_id: required")
    rec["source_system"] = ctx.text(raw.get("source_system"), "source_system", 100) or "default"

    detection = _detection(ctx, raw.get("detection"))
    if detection:
        rec["detection"] = detection
    for key, rows in (
        ("devices", _devices(ctx, raw)),
        ("files", _files(ctx, raw)),
        ("processes", _processes(ctx, raw)),
        ("network", _network(ctx, raw)),
    ):
        if rows:
            rec[key] = rows

    mode = privacy.get("user_identity", "hash")
    users = []
    for i, value in enumerate(ctx.items(raw.get("users"), "users")):
        if not isinstance(value, str):
            ctx.problem(f"users[{i}]: expected a string")
            continue
        token = user_token(value, mode, salt)
        if token and token not in users:
            users.append(token)
    if users:
        rec["users"] = sorted(users)

    mitre = _string_list(ctx, raw.get("mitre"), "mitre", norm_mitre)
    if mitre:
        rec["mitre"] = sorted(mitre)
    tags = _string_list(ctx, raw.get("behavior_tags"), "behavior_tags", norm_tag)
    if tags:
        rec["behavior_tags"] = sorted(tags)

    if lenient:
        return rec, ctx.warnings

    status = _enum(ctx, raw, "investigation_status", STATUSES)
    if status is None and raw.get("investigation_status") is None:
        ctx.errors.append("investigation_status: required (completed or incomplete)")
    rec["investigation_status"] = status
    if raw.get("investigation_date") is not None:
        try:
            rec["investigation_date"] = parse_date(raw["investigation_date"])
        except ValueError as exc:
            ctx.errors.append(f"investigation_date: {exc}")
    else:
        rec["investigation_date"] = now_iso()

    verdict = _enum(ctx, raw, "verdict", VERDICTS)
    certainty = _enum(ctx, raw, "certainty", CERTAINTIES)
    confidence = _enum(ctx, raw, "confidence", CONFIDENCES)
    if status == "completed":
        if verdict is None and not any("verdict:" in e for e in ctx.errors):
            ctx.errors.append("verdict: required when investigation_status is completed")
        if certainty is None and not any("certainty:" in e for e in ctx.errors):
            ctx.errors.append("certainty: required when investigation_status is completed")
        if verdict == "inconclusive" and certainty not in (None, "inconclusive"):
            ctx.errors.append("certainty: an inconclusive verdict must have certainty inconclusive")
    elif status == "incomplete":
        if verdict or certainty or confidence:
            ctx.warnings.append(
                "verdict/certainty/confidence dropped: investigation is not completed, so no verdict is recorded"
            )
        verdict = certainty = confidence = None
    rec["verdict"] = verdict
    rec["certainty"] = certainty
    if confidence:
        rec["confidence"] = confidence

    n_items = limits["max_evidence_items"]
    for field in ("evidence_supporting", "evidence_contradicting"):
        values = _string_list(ctx, raw.get(field), field, max_items=n_items)
        if values:
            rec[field] = values
    conclusion = ctx.text(raw.get("analyst_conclusion"), "analyst_conclusion", limits["max_conclusion_chars"])
    if conclusion:
        rec["analyst_conclusion"] = conclusion
    related = _string_list(ctx, raw.get("related_case_ids"), "related_case_ids", max_chars=200)
    related = [r for r in related if r != case_id]
    if related:
        rec["related_case_ids"] = related
    analyst = ctx.text(raw.get("analyst"), "analyst", 100)
    if analyst:
        rec["analyst"] = analyst

    if status == "completed" and not detection:
        ctx.warnings.append("detection: missing, so no detection fingerprint is generated")
    if ctx.redactions:
        ctx.warnings.append(f"redacted {ctx.redactions} secret-like value(s) before storage")
    if ctx.errors:
        raise ValidationError(ctx.errors)
    return rec, ctx.warnings

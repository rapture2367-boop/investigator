"""On-disk layout and low-level persistence.

<data_dir>/
  index.json                         manifest (counts, schema, timestamps)
  catalog.jsonl                      append-only compact catalog (latest line per case wins)
  cases/<s>/<key>.json               case record (source of truth)
  verdict-history/<s>/<key>.jsonl    append-only verdict events
  alert-fingerprints/<level>/<s>/<fp>.json           read-side aggregate (small)
  alert-fingerprints/<level>/<s>/<fp>.postings.json  full case map (write side)
  entities/<type>/<s>/<h>.json / .postings.json      same split for the inverted index
  recurring-alerts/summary.json      fingerprints seen at least min_occurrences times
  journal/                           write-ahead entries, replayed after a crash
  inbox/                             completion records queued for the stop hook
  quarantine/  backups/  audit.jsonl  .lock  .salt

Lookups read aggregates only; postings files are touched on writes.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import shutil
import time
from collections import Counter
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import SCHEMA_VERSION
from .config import Config
from .fingerprint import LEVELS, fingerprints, index_entities
from .fsutil import (
    CorruptFile,
    WriteLock,
    append_jsonl,
    atomic_write_json,
    dumps,
    ensure_dir,
    iter_jsonl,
    read_json,
    remove,
)
from .normalize import host_identity, now_iso

DATA_DIRS = (
    "cases", "alert-fingerprints", "entities", "recurring-alerts", "verdict-history",
    "journal", "inbox", "quarantine", "backups",
)
DERIVED = ("alert-fingerprints", "entities", "recurring-alerts", "catalog.jsonl", "index.json")
_SLUG = re.compile(r"[^A-Za-z0-9._-]+")


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def case_key(source_system: str, case_id: str) -> str:
    digest = sha(f"{source_system}\x00{case_id}")[:10]
    src = _SLUG.sub("-", source_system)[:40].strip("-") or "src"
    cid = _SLUG.sub("-", case_id)[:80].strip("-") or "case"
    return f"{src}__{cid}__{digest}"


def integrity_of(doc: dict) -> str:
    body = {k: v for k, v in doc.items() if k != "integrity"}
    return sha(dumps(body))


def content_hash(record: dict) -> str:
    return sha(dumps(record))[:32]


def posting_for(doc: dict) -> dict:
    rec = doc["record"]
    entry: dict[str, Any] = {
        "id": doc["case_id"],
        "src": doc["source_system"],
        "d": rec.get("investigation_date"),
        "v": rec.get("verdict"),
        "c": rec.get("certainty"),
        "st": rec.get("investigation_status"),
    }
    devices = sorted({host_identity(d["hostname"]) for d in rec.get("devices") or [] if d.get("hostname")}
                     | {"id:" + d["device_id"].lower() for d in rec.get("devices") or []
                        if d.get("device_id") and not d.get("hostname")})
    if devices:
        entry["dev"] = devices
    if rec.get("users"):
        entry["usr"] = rec["users"]
    name = (rec.get("detection") or {}).get("name")
    if name:
        entry["det"] = name
    return entry


def aggregate(postings: dict[str, dict], recent_n: int) -> dict:
    dates = [p["d"] for p in postings.values() if p.get("d")]
    devices: set[str] = set()
    users: set[str] = set()
    verdicts: Counter = Counter()
    for entry in postings.values():
        devices.update(entry.get("dev") or [])
        users.update(entry.get("usr") or [])
        verdicts[entry.get("v") or "pending"] += 1
    ordered = sorted(postings.items(), key=lambda kv: kv[1].get("d") or "", reverse=True)
    return {
        "occurrences": len(postings),
        "first_seen": min(dates) if dates else None,
        "last_seen": max(dates) if dates else None,
        "unique_devices": len(devices),
        "unique_users": len(users),
        "verdicts": dict(sorted(verdicts.items())),
        "recent": [dict(entry, k=key) for key, entry in ordered[:recent_n]],
        "truncated": len(postings) > recent_n,
    }


def index_of(doc: dict | None) -> dict[str, Any]:
    """The fingerprint and entity keys a case document contributes to."""
    if not doc:
        return {"fps": {}, "entities": set()}
    fps = {level: doc["fingerprints"].get(level) for level in LEVELS if doc["fingerprints"].get(level)}
    ents = set(index_entities(doc["record"]))
    for rel in doc["record"].get("related_case_ids") or []:
        ents.add(("related_case", case_key(doc["source_system"], rel)))
    return {"fps": fps, "entities": ents}


class Store:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.root = cfg.data_dir
        self.fsync = bool(cfg.get("write", "fsync"))
        self.recent_n = int(cfg.get("lookup", "recent_postings"))
        self.index_path = self.root / "index.json"
        self.catalog_path = self.root / "catalog.jsonl"
        self.audit_path = self.root / "audit.jsonl"
        self.recurring_path = self.root / "recurring-alerts" / "summary.json"
        self._salt: bytes | None = None

    # ------------------------------------------------------------------ paths

    def exists(self) -> bool:
        return self.index_path.exists() or (self.root / "cases").exists()

    def init(self) -> None:
        ensure_dir(self.root)
        for name in DATA_DIRS:
            ensure_dir(self.root / name)
        if not self.index_path.exists():
            self.write_manifest({"cases": 0}, created=True)

    def lock(self) -> WriteLock:
        return WriteLock(self.root / ".lock", float(self.cfg.get("write", "lock_timeout_s")))

    def salt(self) -> bytes:
        if self._salt is not None:
            return self._salt
        path = self.root / ".salt"
        ensure_dir(self.root)
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(secrets.token_hex(32))
        except FileExistsError:
            pass
        text = path.read_text().strip()
        if len(text) < 32:
            raise RuntimeError(f"{path} is damaged; restore it from a backup to keep user hashes stable")
        self._salt = bytes.fromhex(text)
        return self._salt

    def case_path(self, key: str) -> Path:
        return self.root / "cases" / key[-10:-8] / f"{key}.json"

    def verdict_path(self, key: str) -> Path:
        return self.root / "verdict-history" / key[-10:-8] / f"{key}.jsonl"

    def fp_paths(self, level: str, fp: str) -> tuple[Path, Path]:
        base = self.root / "alert-fingerprints" / level / fp[:2]
        return base / f"{fp}.json", base / f"{fp}.postings.json"

    def entity_paths(self, etype: str, value: str) -> tuple[Path, Path]:
        digest = sha(f"{etype}\x00{value}")[:32]
        base = self.root / "entities" / etype / digest[:2]
        return base / f"{digest}.json", base / f"{digest}.postings.json"

    # ------------------------------------------------------------------ reads

    def read_case(self, key: str) -> dict | None:
        doc = read_json(self.case_path(key))
        if doc is None:
            return None
        if not isinstance(doc, dict) or doc.get("integrity") != integrity_of(doc):
            raise CorruptFile(self.case_path(key), "integrity check failed")
        return upgrade(doc)

    def read_fp(self, level: str, fp: str) -> dict | None:
        return read_json(self.fp_paths(level, fp)[0])

    def read_entity(self, etype: str, value: str) -> dict | None:
        return read_json(self.entity_paths(etype, value)[0])

    def read_verdicts(self, key: str) -> list[dict]:
        return [event for _, event in iter_jsonl(self.verdict_path(key)) if event]

    def read_manifest(self) -> dict | None:
        return read_json(self.index_path)

    def iter_case_files(self) -> Iterator[Path]:
        base = self.root / "cases"
        if not base.exists():
            return
        for shard in sorted(base.iterdir()):
            if shard.is_dir():
                for path in sorted(shard.glob("*.json")):
                    yield path

    def catalog(self) -> dict[str, dict]:
        """Latest catalog entry per case key (tombstones removed)."""
        latest: dict[str, dict] = {}
        for _, row in iter_jsonl(self.catalog_path):
            if not row or "k" not in row:
                continue
            if row.get("op") == "del":
                latest.pop(row["k"], None)
            else:
                latest[row["k"]] = row
        return latest

    # ------------------------------------------------------------------ writes

    def write_manifest(self, counts: dict, created: bool = False, **extra: Any) -> None:
        current = {} if created else (read_json(self.index_path) or {})
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "created_at": current.get("created_at") or now_iso(),
            "updated_at": now_iso(),
            "generation": int(current.get("generation") or 0) + 1,
            "counts": dict(current.get("counts") or {}, **counts),
            "last_rebuild": current.get("last_rebuild"),
        }
        manifest.update(extra)
        atomic_write_json(self.index_path, manifest, fsync=self.fsync)

    def audit(self, op: str, **fields: Any) -> None:
        append_jsonl(self.audit_path, dict(fields, op=op, ts=now_iso()))

    def _update_postings(self, agg_path: Path, post_path: Path, key: str, entry: dict | None,
                         header: dict) -> dict | None:
        try:
            postings = read_json(post_path) or {}
        except CorruptFile:
            postings = {}
        postings = postings.get("cases", {}) if isinstance(postings, dict) else {}
        if entry is None:
            if key not in postings:
                return None
            postings.pop(key)
        else:
            if postings.get(key) == entry:
                try:
                    current = read_json(agg_path)
                except CorruptFile:
                    current = None
                if current:
                    return current
            postings[key] = entry
        if not postings:
            remove(agg_path)
            remove(post_path)
            return dict(header, occurrences=0)
        atomic_write_json(post_path, {"cases": postings})
        agg = dict(header, schema_version=SCHEMA_VERSION, updated_at=now_iso(),
                   **aggregate(postings, self.recent_n))
        atomic_write_json(agg_path, agg)
        return agg

    def apply_index(self, key: str, new_doc: dict | None, old_doc: dict | None) -> list[dict]:
        """Move a case's postings from old_doc's keys to new_doc's. Returns touched fp aggregates."""
        old_idx, new_idx = index_of(old_doc), index_of(new_doc)
        entry = posting_for(new_doc) if new_doc else None
        labels = (new_doc or old_doc or {}).get("fingerprints", {}).get("labels", {})
        touched = []
        for level in LEVELS:
            old_fp, new_fp = old_idx["fps"].get(level), new_idx["fps"].get(level)
            header = {"kind": "fingerprint", "level": level}
            if old_fp and old_fp != new_fp:
                agg = self._update_postings(*self.fp_paths(level, old_fp), key, None,
                                            dict(header, fingerprint=old_fp, label=labels.get(level)))
                if agg is not None:
                    touched.append(agg)
            if new_fp:
                agg = self._update_postings(*self.fp_paths(level, new_fp), key, entry,
                                            dict(header, fingerprint=new_fp, label=labels.get(level)))
                if agg is not None:
                    touched.append(agg)
        for etype, value in old_idx["entities"] - new_idx["entities"]:
            self._update_postings(*self.entity_paths(etype, value), key, None,
                                  {"kind": "entity", "type": etype, "value": value})
        for etype, value in new_idx["entities"]:
            self._update_postings(*self.entity_paths(etype, value), key, entry,
                                  {"kind": "entity", "type": etype, "value": value})
        return touched

    def update_recurring(self, touched: Iterable[dict]) -> None:
        touched = [t for t in touched if t.get("fingerprint")]
        if not touched:
            return
        try:
            summary = read_json(self.recurring_path) or {}
        except CorruptFile:
            summary = {}
        entries = summary.get("fingerprints", {})
        min_occ = int(self.cfg.get("recurrence", "min_occurrences"))
        changed = False
        for agg in touched:
            fp = agg["fingerprint"]
            if agg.get("occurrences", 0) >= min_occ:
                entries[fp] = {
                    "level": agg["level"], "label": agg.get("label"),
                    "occurrences": agg["occurrences"], "first_seen": agg.get("first_seen"),
                    "last_seen": agg.get("last_seen"), "unique_devices": agg.get("unique_devices"),
                    "unique_users": agg.get("unique_users"), "verdicts": agg.get("verdicts"),
                }
                changed = True
            elif fp in entries:
                entries.pop(fp)
                changed = True
        if not changed:
            return
        cap = int(self.cfg.get("recurrence", "summary_max_entries"))
        if len(entries) > cap:
            keep = sorted(entries.items(), key=lambda kv: kv[1]["occurrences"], reverse=True)[:cap]
            entries = dict(keep)
        atomic_write_json(self.recurring_path, {
            "schema_version": SCHEMA_VERSION, "updated_at": now_iso(),
            "min_occurrences": min_occ, "fingerprints": entries,
        })

    def catalog_line(self, doc: dict) -> dict:
        rec = doc["record"]
        det = rec.get("detection") or {}
        return {
            "op": "put", "k": doc["key"], "id": doc["case_id"], "src": doc["source_system"],
            "d": rec.get("investigation_date"), "det": det.get("name"), "prov": det.get("source"),
            "v": rec.get("verdict"), "c": rec.get("certainty"), "st": rec.get("investigation_status"),
            "hosts": sorted({d["hostname"] for d in rec.get("devices") or [] if d.get("hostname")}),
            "fx": doc["fingerprints"].get("exact"), "fb": doc["fingerprints"].get("behavioral"),
            "fd": doc["fingerprints"].get("detection"), "rev": doc["revision"], "ts": now_iso(),
        }

    def append_verdict_event(self, key: str, event: dict) -> bool:
        path = self.verdict_path(key)
        for existing in self.read_verdicts(key):
            if existing.get("rev") == event.get("rev"):
                return False
        append_jsonl(path, event, fsync=self.fsync)
        return True

    # ------------------------------------------------------------------ transactions

    def _journal(self, entry: dict) -> Path:
        path = self.root / "journal" / f"{time.time_ns()}-{entry['key']}.json"
        atomic_write_json(path, entry, fsync=self.fsync)
        return path

    def commit(self, new_doc: dict, old_doc: dict | None, verdict_event: dict | None) -> list[dict]:
        """Persist one case revision. Caller holds the lock."""
        journal = self._journal({"op": "put", "key": new_doc["key"], "new": new_doc,
                                 "old": old_doc, "verdict_event": verdict_event})
        touched = self._effects_put(new_doc, old_doc, verdict_event)
        if old_doc is None:
            self._bump_cases(+1)
        else:
            self.write_manifest({})
        remove(journal)
        return touched

    def commit_delete(self, old_doc: dict) -> None:
        journal = self._journal({"op": "delete", "key": old_doc["key"], "old": old_doc})
        self._effects_delete(old_doc)
        self._bump_cases(-1)
        remove(journal)

    def _effects_put(self, new_doc: dict, old_doc: dict | None, verdict_event: dict | None) -> list[dict]:
        key = new_doc["key"]
        atomic_write_json(self.case_path(key), new_doc, fsync=self.fsync)
        if verdict_event:
            self.append_verdict_event(key, verdict_event)
        touched = self.apply_index(key, new_doc, old_doc)
        self.update_recurring(touched)
        append_jsonl(self.catalog_path, self.catalog_line(new_doc))
        return touched

    def _effects_delete(self, old_doc: dict) -> None:
        key = old_doc["key"]
        touched = self.apply_index(key, None, old_doc)
        self.update_recurring(touched)
        remove(self.case_path(key))
        remove(self.verdict_path(key))
        append_jsonl(self.catalog_path, {"op": "del", "k": key, "ts": now_iso()})

    def _bump_cases(self, delta: int) -> None:
        manifest = read_json(self.index_path) or {}
        count = int((manifest.get("counts") or {}).get("cases") or 0) + delta
        self.write_manifest({"cases": max(count, 0)})

    def recover(self) -> int:
        """Replay journal entries left by an interrupted write. Caller holds the lock."""
        base = self.root / "journal"
        if not base.exists():
            return 0
        entries = sorted(base.glob("*.json"))
        replayed = 0
        for path in entries:
            try:
                entry = read_json(path)
            except CorruptFile:
                shutil.move(str(path), str(self.root / "quarantine" / path.name))
                continue
            if not entry:
                continue
            if entry.get("op") == "put":
                self._effects_put(entry["new"], entry.get("old"), entry.get("verdict_event"))
            elif entry.get("op") == "delete":
                self._effects_delete(entry["old"])
            remove(path)
            replayed += 1
        if replayed:
            self.write_manifest({"cases": sum(1 for _ in self.iter_case_files())})
            self.audit("recover", replayed=replayed)
        return replayed


def upgrade(doc: dict) -> dict:
    """Bring an older case document to SCHEMA_VERSION.

    Register migrations as MIGRATIONS[from_version] = fn(doc) -> doc.
    """
    version = int(doc.get("schema_version") or 1)
    if version > SCHEMA_VERSION:
        raise CorruptFile(Path(doc.get("key", "?")),
                          f"schema_version {version} is newer than supported {SCHEMA_VERSION}")
    while version < SCHEMA_VERSION:
        doc = MIGRATIONS[version](doc)
        version = int(doc["schema_version"])
    return doc


MIGRATIONS: dict[int, Any] = {}


def build_doc(record: dict, old_doc: dict | None, op: str, extra_changed: list[str] | None = None) -> dict:
    key = case_key(record["source_system"], record["case_id"])
    fps = fingerprints(record)
    chash = content_hash(record)
    now = now_iso()
    revision = (old_doc["revision"] + 1) if old_doc else 1
    history = list(old_doc.get("history", [])) if old_doc else []
    changed = sorted(
        field for field in set(record) | set(old_doc["record"] if old_doc else {})
        if not old_doc or record.get(field) != old_doc["record"].get(field)
    ) if old_doc else []
    history.append({"revision": revision, "at": now, "op": op, "content_hash": chash,
                    "changed": changed + (extra_changed or [])})
    doc = {
        "schema_version": SCHEMA_VERSION,
        "key": key,
        "case_id": record["case_id"],
        "source_system": record["source_system"],
        "revision": revision,
        "created_at": old_doc["created_at"] if old_doc else now,
        "updated_at": now,
        "content_hash": chash,
        "fingerprints": fps,
        "record": record,
        "auto_related": old_doc.get("auto_related", []) if old_doc else [],
        "history": history[-50:],
    }
    doc["integrity"] = integrity_of(doc)
    return doc


def seal(doc: dict) -> dict:
    doc["integrity"] = integrity_of(doc)
    return doc

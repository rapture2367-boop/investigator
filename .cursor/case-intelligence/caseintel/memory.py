"""High-level case memory API.

Capabilities (CLI subcommand / MCP tool):
  SEARCH_CASE_HISTORY      lookup
  FIND_RECURRING_ALERTS    recurring
  GET_CASE_DETAILS         case
  GET_RELATED_CASES        related
  GET_ALERT_FREQUENCY      frequency
  GET_HISTORICAL_VERDICTS  verdicts
  UPDATE_CASE_MEMORY       update
  REBUILD_MEMORY_INDEX     rebuild

Reads never take the write lock and never load more than a bounded number of
small files. Writes are serialized by a lock, journaled, and idempotent.
"""

from __future__ import annotations

import gzip
import json
import shutil
import tarfile
import tempfile
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import SCHEMA_VERSION
from .config import Config, load_config
from .fingerprint import (
    CONTEXT_ENTITY_TYPES,
    ENTITY_WEIGHTS,
    LEVELS,
    artifacts,
    device_identities,
    fingerprints,
    index_entities,
)
from .fsutil import (
    IO_STATS,
    CorruptFile,
    LockTimeout,
    atomic_write_json,
    dumps,
    ensure_dir,
    read_json,
    remove,
)
from .normalize import (
    BENIGN_VERDICTS,
    CERTAINTIES,
    CONFIDENCES,
    MALICIOUS_VERDICTS,
    VERDICTS,
    ValidationError,
    normalize_record,
    now_iso,
)
from .store import (
    DERIVED,
    Store,
    aggregate,
    build_doc,
    case_key,
    content_hash,
    index_of,
    integrity_of,
    posting_for,
    seal,
)

HISTORICAL_NOTICE = (
    "HISTORICAL CONTEXT ONLY - not evidence for the current alert. Do not adopt prior verdicts; "
    "decide from current evidence. Same detection name alone does not mean identical activity."
)
LEVEL_WEIGHTS = {"exact": 100, "behavioral": 60, "detection": 5}
BACKUP_MEMBERS = (
    "index.json", "catalog.jsonl", "audit.jsonl", ".salt", "cases", "verdict-history",
    "alert-fingerprints", "entities", "recurring-alerts", "journal",
)
MATCH_ORDER = ("same-case", "exact", "behavioral", "shared-indicator", "related", "same-context", "detection-only")
SUBSET_EXACT = "same activity, same device"
SUBSET_BEHAVIORAL = "same activity"


class MemoryError_(Exception):
    pass


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 2)


def _io_delta(before: dict) -> dict:
    return {"files_read": IO_STATS["reads"] - before["reads"],
            "bytes_read": IO_STATS["read_bytes"] - before["read_bytes"],
            "files_written": IO_STATS["writes"] - before["writes"],
            "bytes_written": IO_STATS["write_bytes"] - before["write_bytes"]}


class Memory:
    def __init__(self, cfg: Config | None = None) -> None:
        self.cfg = cfg or load_config()
        self.store = Store(self.cfg)
        self._read_warnings: list[str] = []
        self._truncated = False

    @property
    def enabled(self) -> bool:
        return bool(self.cfg.get("enabled"))

    def _require_enabled(self) -> None:
        if not self.enabled:
            raise MemoryError_("case memory is disabled in memory-config.json (enabled: false)")

    def _salt_if_present(self) -> bytes | None:
        return self.store.salt() if (self.store.root / ".salt").exists() else None

    def _key(self, case_id: str, source_system: str | None) -> str:
        return case_key(source_system or "default", case_id.strip())

    # ================================================================== writes

    def update(self, raw: Any, defer: bool = False, op: str = "ingest",
               allow_shared_alerts: bool = False) -> dict:
        """UPDATE_CASE_MEMORY: validate, fingerprint, link and persist one case record."""
        self._require_enabled()
        start = time.perf_counter()
        before = dict(IO_STATS)
        self.store.init()
        record, warnings = normalize_record(raw, self.cfg.get("limits"), self.cfg.get("privacy"),
                                            self.store.salt())
        if defer:
            path = self._queue(raw, "deferred by caller")
            return {"status": "queued", "case_id": record["case_id"], "inbox_file": str(path),
                    "detail": "persisted by the stop hook or `drain-inbox`", "warnings": warnings}
        try:
            with self.store.lock():
                self.store.recover()
                result = self._apply(record, raw, op, allow_shared_alerts)
        except LockTimeout as exc:
            path = self._queue(raw, str(exc))
            return {"status": "queued", "case_id": record["case_id"], "inbox_file": str(path),
                    "detail": "memory busy; record queued for the stop hook", "warnings": warnings}
        result["warnings"] = warnings + result.get("warnings", [])
        result["stats"] = dict(elapsed_ms=_ms(start), **_io_delta(before))
        return result

    def _apply(self, record: dict, raw: dict, op: str, allow_shared_alerts: bool,
               reason: str | None = None) -> dict:
        key = case_key(record["source_system"], record["case_id"])
        warnings: list[str] = []
        try:
            old = self.store.read_case(key)
        except CorruptFile as exc:
            self._quarantine(self.store.case_path(key))
            warnings.append(f"previous record was corrupt and was quarantined ({exc.reason})")
            old = None

        if old:
            old_rec = old["record"]
            if isinstance(raw, dict) and raw.get("investigation_date") is None:
                record["investigation_date"] = old_rec.get("investigation_date")
            if content_hash(record) == old["content_hash"]:
                return {"status": "duplicate", "case_id": record["case_id"], "key": key,
                        "revision": old["revision"],
                        "detail": "identical record already stored; nothing changed"}
            if old_rec.get("verdict") and record.get("investigation_status") != "completed":
                return {"status": "rejected", "case_id": record["case_id"], "key": key,
                        "errors": [f"case already has a completed verdict ({old_rec['verdict']}); an incomplete "
                                   "record cannot replace it. Use `correct` to change a verdict."]}

        if not allow_shared_alerts:
            for alert_id in (record.get("detection") or {}).get("alert_ids") or []:
                agg = self._safe(self.store.read_entity, "alert_id", alert_id)
                others = [p for p in (agg or {}).get("recent", []) if p["k"] != key]
                if others:
                    return {"status": "rejected", "case_id": record["case_id"], "key": key,
                            "errors": [f"alert id {alert_id!r} is already recorded under case "
                                       f"{others[0]['id']!r} ({others[0]['src']}). Storing it again would "
                                       "double-count recurrence. Pass allow_shared_alerts for merged cases."]}

        doc = build_doc(record, old, op)
        matches = self._candidates(record, exclude_key=key, deadline=None)
        ranked = self._rank(matches)[:10]
        doc["auto_related"] = [
            {"case_id": m["posting"]["id"], "source_system": m["posting"]["src"], "match": m["match"],
             "score": m["score"]} for m in ranked if m["match"] not in ("detection-only", "same-context")
        ]
        seal(doc)

        old_v = (old or {}).get("record", {})
        event = None
        if (record.get("verdict"), record.get("certainty"), record.get("confidence")) != (
                old_v.get("verdict"), old_v.get("certainty"), old_v.get("confidence")):
            event = {
                "rev": doc["revision"], "at": now_iso(), "op": op,
                "verdict": record.get("verdict"), "certainty": record.get("certainty"),
                "confidence": record.get("confidence"),
                "status": record.get("investigation_status"),
                "previous": ({"verdict": old_v.get("verdict"), "certainty": old_v.get("certainty"),
                              "confidence": old_v.get("confidence")} if old else None),
                "actor": record.get("analyst"), "reason": reason,
            }
        touched = self.store.commit(doc, old, event)
        self.store.audit(op, case_id=record["case_id"], key=key, revision=doc["revision"])

        recurrence = [
            {"level": t["level"], "label": t.get("label"), "occurrences": t["occurrences"],
             "unique_devices": t.get("unique_devices"), "unique_users": t.get("unique_users"),
             "first_seen": t.get("first_seen"), "last_seen": t.get("last_seen"), "verdicts": t.get("verdicts")}
            for t in touched if t.get("fingerprint") and t["occurrences"]
            and t["fingerprint"] == doc["fingerprints"].get(t["level"])
        ]
        result: dict[str, Any] = {
            "status": "created" if old is None else "updated",
            "case_id": record["case_id"], "key": key, "revision": doc["revision"],
            "fingerprints": {k: doc["fingerprints"][k] for k in LEVELS},
            "recurrence": recurrence,
            "related": doc["auto_related"][:5],
            "warnings": warnings,
        }
        if event and old and old_v.get("verdict") and old_v.get("verdict") != record.get("verdict"):
            result["verdict_change"] = {"from": old_v.get("verdict"), "to": record.get("verdict"),
                                        "detail": "previous verdict preserved in verdict history"}
        return result

    def correct(self, case_id: str, source_system: str | None, reason: str, analyst: str | None = None,
                verdict: str | None = None, certainty: str | None = None, confidence: str | None = None,
                conclusion: str | None = None) -> dict:
        """Manual correction. Previous values stay in verdict history and record history."""
        self._require_enabled()
        if not reason or not reason.strip():
            raise ValidationError(["reason: required for a correction"])
        if verdict and verdict not in VERDICTS:
            raise ValidationError([f"verdict: must be one of {list(VERDICTS)}"])
        if certainty and certainty not in CERTAINTIES:
            raise ValidationError([f"certainty: must be one of {list(CERTAINTIES)}"])
        if confidence and confidence not in CONFIDENCES:
            raise ValidationError([f"confidence: must be one of {list(CONFIDENCES)}"])
        key = self._key(case_id, source_system)
        with self.store.lock():
            self.store.recover()
            old = self.store.read_case(key)
            if old is None:
                return {"status": "not_found", "case_id": case_id}
            raw = dict(old["record"])
            if verdict:
                raw["verdict"] = verdict
                raw["investigation_status"] = "completed"
            if certainty:
                raw["certainty"] = certainty
            if confidence:
                raw["confidence"] = confidence
            if conclusion:
                raw["analyst_conclusion"] = conclusion
            if analyst:
                raw["analyst"] = analyst
            record, warnings = normalize_record(raw, self.cfg.get("limits"), self.cfg.get("privacy"),
                                                self.store.salt())
            result = self._apply(record, raw, "correction", allow_shared_alerts=True, reason=reason.strip())
        result["warnings"] = warnings + result.get("warnings", [])
        return result

    def delete(self, case_id: str, source_system: str | None, reason: str | None = None) -> dict:
        self._require_enabled()
        key = self._key(case_id, source_system)
        with self.store.lock():
            self.store.recover()
            try:
                old = self.store.read_case(key)
            except CorruptFile:
                self._quarantine(self.store.case_path(key))
                remove(self.store.verdict_path(key))
                self.store.audit("delete", key=key, case_id=case_id, reason=reason, note="corrupt record")
                self.rebuild(_locked=True)
                return {"status": "deleted", "case_id": case_id, "detail": "corrupt record removed; indexes rebuilt"}
            if old is None:
                return {"status": "not_found", "case_id": case_id}
            self.store.commit_delete(old)
            self.store.audit("delete", key=key, case_id=case_id, reason=reason)
        return {"status": "deleted", "case_id": case_id, "key": key}

    def prune(self, older_than_days: int | None = None, confirm: bool = False) -> dict:
        self._require_enabled()
        days = older_than_days if older_than_days is not None else self.cfg.get("retention_days")
        if days is None:
            return {"status": "ok", "detail": "retention_days is null; nothing to prune", "deleted": []}
        cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")
        expired = [row for row in self.store.catalog().values() if (row.get("d") or "9999") < cutoff]
        if not confirm:
            return {"status": "dry_run", "cutoff": cutoff, "would_delete": len(expired),
                    "cases": [r["id"] for r in expired[:50]]}
        deleted = []
        with self.store.lock():
            self.store.recover()
            for row in expired:
                try:
                    old = self.store.read_case(row["k"])
                except CorruptFile:
                    self._quarantine(self.store.case_path(row["k"]))
                    continue
                if old:
                    self.store.commit_delete(old)
                    deleted.append(row["id"])
            self.store.audit("prune", cutoff=cutoff, deleted=len(deleted))
        return {"status": "pruned", "cutoff": cutoff, "deleted": len(deleted)}

    def _queue(self, raw: Any, reason: str) -> Path:
        path = self.store.root / "inbox" / f"{time.time_ns()}.json"
        atomic_write_json(path, {"queued_at": now_iso(), "reason": reason, "record": raw}, fsync=True)
        return path

    def drain_inbox(self, max_items: int = 200) -> dict:
        """Persist queued completion records (used by the stop hook)."""
        inbox = self.store.root / "inbox"
        if not self.enabled or not inbox.exists():
            return {"status": "ok", "processed": 0, "results": []}
        files = sorted(inbox.glob("*.json"))[:max_items]
        results = []
        for path in files:
            try:
                entry = read_json(path)
            except CorruptFile as exc:
                self._reject(path, [exc.reason])
                results.append({"file": path.name, "status": "rejected", "errors": [exc.reason]})
                continue
            raw = entry.get("record") if isinstance(entry, dict) and "record" in entry else entry
            try:
                outcome = self.update(raw)
            except ValidationError as exc:
                self._reject(path, exc.errors)
                results.append({"file": path.name, "status": "rejected", "errors": exc.errors,
                                "case_id": (raw or {}).get("case_id") if isinstance(raw, dict) else None})
                continue
            if outcome["status"] == "queued":
                remove(Path(outcome["inbox_file"]))
                results.append({"file": path.name, "status": "busy"})
                break
            if outcome["status"] == "rejected":
                self._reject(path, outcome.get("errors", []))
            else:
                remove(path)
            results.append({"file": path.name, "status": outcome["status"], "case_id": outcome.get("case_id"),
                            "errors": outcome.get("errors")})
        return {"status": "ok", "processed": len(results), "results": results}

    def _reject(self, path: Path, errors: list[str]) -> None:
        target = path.parent / "rejected"
        ensure_dir(target)
        shutil.move(str(path), str(target / path.name))
        (target / (path.stem + ".errors.txt")).write_text("\n".join(errors) + "\n", encoding="utf-8")

    def _quarantine(self, path: Path) -> Path | None:
        if not path.exists():
            return None
        target = self.store.root / "quarantine" / f"{int(time.time())}-{path.name}"
        ensure_dir(target.parent)
        shutil.move(str(path), str(target))
        self.store.audit("quarantine", file=path.name)
        return target

    # ================================================================== index maintenance

    def rebuild(self, _locked: bool = False) -> dict:
        """REBUILD_MEMORY_INDEX: regenerate every derived index from case records."""
        self._require_enabled()
        if not _locked:
            with self.store.lock():
                self.store.recover()
                return self._rebuild()
        return self._rebuild()

    def _rebuild(self) -> dict:
        start = time.perf_counter()
        store = self.store
        store.init()
        tmp = Path(tempfile.mkdtemp(prefix=".rebuild-", dir=str(store.root)))
        fp_post: dict[tuple[str, str], dict] = defaultdict(dict)
        fp_label: dict[tuple[str, str], str | None] = {}
        ent_post: dict[tuple[str, str], dict] = defaultdict(dict)
        catalog_lines = []
        quarantined = []
        cases = 0
        for path in list(store.iter_case_files()):
            try:
                doc = read_json(path)
                if not isinstance(doc, dict) or doc.get("integrity") != integrity_of(doc):
                    raise CorruptFile(path, "integrity check failed")
            except CorruptFile:
                quarantined.append(path.name)
                self._quarantine(path)
                continue
            cases += 1
            key = doc["key"]
            entry = posting_for(doc)
            idx = index_of(doc)
            for level, fp in idx["fps"].items():
                fp_post[(level, fp)][key] = entry
                fp_label[(level, fp)] = doc["fingerprints"].get("labels", {}).get(level)
            for etype, value in idx["entities"]:
                ent_post[(etype, value)][key] = entry
            catalog_lines.append(store.catalog_line(doc))

        tmp_store = Store(self.cfg)
        tmp_store.root = tmp
        recurring = {}
        min_occ = int(self.cfg.get("recurrence", "min_occurrences"))
        for (level, fp), postings in fp_post.items():
            agg_path, post_path = tmp_store.fp_paths(level, fp)
            agg = dict({"kind": "fingerprint", "level": level, "fingerprint": fp, "label": fp_label[(level, fp)]},
                       schema_version=SCHEMA_VERSION, updated_at=now_iso(), **aggregate(postings, store.recent_n))
            atomic_write_json(post_path, {"cases": postings})
            atomic_write_json(agg_path, agg)
            if agg["occurrences"] >= min_occ:
                recurring[fp] = {k: agg.get(k) for k in ("level", "label", "occurrences", "first_seen", "last_seen",
                                                          "unique_devices", "unique_users", "verdicts")}
        for (etype, value), postings in ent_post.items():
            agg_path, post_path = tmp_store.entity_paths(etype, value)
            atomic_write_json(post_path, {"cases": postings})
            atomic_write_json(agg_path, dict({"kind": "entity", "type": etype, "value": value},
                                             schema_version=SCHEMA_VERSION, updated_at=now_iso(),
                                             **aggregate(postings, store.recent_n)))
        cap = int(self.cfg.get("recurrence", "summary_max_entries"))
        recurring = dict(sorted(recurring.items(), key=lambda kv: kv[1]["occurrences"], reverse=True)[:cap])
        atomic_write_json(tmp / "recurring-alerts" / "summary.json", {
            "schema_version": SCHEMA_VERSION, "updated_at": now_iso(), "min_occurrences": min_occ,
            "fingerprints": recurring})
        with (tmp / "catalog.jsonl").open("w", encoding="utf-8") as handle:
            for line in sorted(catalog_lines, key=lambda r: r.get("d") or ""):
                handle.write(dumps(line) + "\n")
        old_manifest = self._safe(store.read_manifest) or {}
        atomic_write_json(tmp / "index.json", {
            "schema_version": SCHEMA_VERSION, "created_at": old_manifest.get("created_at") or now_iso(),
            "updated_at": now_iso(), "generation": int(old_manifest.get("generation") or 0) + 1,
            "counts": {"cases": cases}, "last_rebuild": now_iso()})

        stamp = time.time_ns()
        for name in DERIVED:
            src, dst = tmp / name, store.root / name
            if not src.exists():
                ensure_dir(src)
            old = store.root / f".old-{stamp}-{name}"
            if dst.exists():
                dst.rename(old)
            src.rename(dst)
            if old.exists():
                shutil.rmtree(old) if old.is_dir() else old.unlink()
        shutil.rmtree(tmp, ignore_errors=True)
        store.audit("rebuild", cases=cases, quarantined=len(quarantined))
        return {"status": "rebuilt", "cases": cases, "fingerprints": len(fp_post), "entities": len(ent_post),
                "recurring": len(recurring), "quarantined": quarantined, "elapsed_ms": _ms(start)}

    def validate(self, repair: bool = False, deep: bool = True) -> dict:
        """Integrity validation. With repair: replay journal, quarantine corrupt
        records, restore them from the newest backup when possible, rebuild indexes."""
        store = self.store
        report: dict[str, Any] = {"data_dir": str(store.root), "errors": [], "warnings": []}
        if not store.exists():
            report["status"] = "empty"
            return report
        try:
            manifest = store.read_manifest()
            if manifest and int(manifest.get("schema_version") or 0) > SCHEMA_VERSION:
                report["errors"].append(f"index.json schema_version {manifest['schema_version']} is newer than "
                                        f"supported {SCHEMA_VERSION}")
        except CorruptFile as exc:
            manifest = None
            report["errors"].append(f"index.json corrupt: {exc.reason}")
        journal = list((store.root / "journal").glob("*.json")) if (store.root / "journal").exists() else []
        if journal:
            report["warnings"].append(f"{len(journal)} interrupted write(s) in journal/")
        corrupt, cases = [], 0
        missing_postings = 0
        for path in store.iter_case_files():
            try:
                doc = read_json(path)
                if not isinstance(doc, dict) or doc.get("integrity") != integrity_of(doc):
                    raise CorruptFile(path, "integrity check failed")
                if path.stem != doc.get("key"):
                    raise CorruptFile(path, "file name does not match record key")
            except CorruptFile as exc:
                corrupt.append({"file": str(path.relative_to(store.root)), "reason": exc.reason})
                continue
            cases += 1
            if deep:
                idx = index_of(doc)
                checks = [store.fp_paths(level, fp)[1] for level, fp in idx["fps"].items()]
                checks += [store.entity_paths(t, v)[1] for t, v in idx["entities"]]
                for post in checks:
                    try:
                        data = read_json(post) or {}
                    except CorruptFile:
                        data = {}
                    if doc["key"] not in data.get("cases", {}):
                        missing_postings += 1
        if corrupt:
            report["errors"].append(f"{len(corrupt)} corrupt case record(s)")
            report["corrupt"] = corrupt
        if missing_postings:
            report["errors"].append(f"{missing_postings} missing index posting(s); run rebuild")
        if manifest and (manifest.get("counts") or {}).get("cases") != cases:
            report["warnings"].append(f"manifest count {(manifest.get('counts') or {}).get('cases')} != "
                                      f"{cases} case files")
        pending = len(list((store.root / "inbox").glob("*.json"))) if (store.root / "inbox").exists() else 0
        if pending:
            report["warnings"].append(f"{pending} queued record(s) in inbox/")
        report["cases"] = cases

        if repair and (report["errors"] or report["warnings"]):
            with store.lock():
                replayed = store.recover()
                restored = []
                for item in corrupt:
                    path = store.root / item["file"]
                    self._quarantine(path)
                    if self._restore_from_backup(item["file"]):
                        restored.append(item["file"])
                rebuilt = self._rebuild()
            report["repair"] = {"journal_replayed": replayed, "quarantined": len(corrupt),
                                "restored_from_backup": restored, "rebuild": rebuilt}
            report["status"] = "repaired"
        else:
            report["status"] = "ok" if not report["errors"] else "errors"
        return report

    def _restore_from_backup(self, rel: str) -> bool:
        backups = sorted((self.store.root / "backups").glob("case-memory-*.tar.gz"), reverse=True)
        for archive in backups:
            try:
                with tarfile.open(archive, "r:gz") as tar:
                    member = tar.getmember(rel)
                    data = tar.extractfile(member).read()  # type: ignore[union-attr]
                doc = json.loads(data)
                if doc.get("integrity") == integrity_of(doc):
                    atomic_write_json(self.store.root / rel, doc, fsync=True)
                    self.store.audit("restore_record", file=rel, archive=archive.name)
                    return True
            except (KeyError, OSError, tarfile.TarError, json.JSONDecodeError):
                continue
        return False

    # ================================================================== backup / export

    def _inside_workspace(self, path: Path, allow_outside: bool) -> Path:
        path = path.expanduser().resolve()
        if not allow_outside:
            try:
                path.relative_to(self.cfg.workspace)
            except ValueError as exc:
                raise MemoryError_(f"{path} is outside the workspace {self.cfg.workspace}; "
                                   "pass --allow-outside-workspace to permit it") from exc
        return path

    def backup(self) -> dict:
        self._require_enabled()
        store = self.store
        if not store.exists():
            return {"status": "empty"}
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        target = store.root / "backups" / f"case-memory-{stamp}.tar.gz"
        ensure_dir(target.parent)
        with store.lock():
            tmp = target.with_suffix(".partial")
            with tarfile.open(tmp, "w:gz") as tar:
                for name in BACKUP_MEMBERS:
                    child = store.root / name
                    if child.exists():
                        tar.add(str(child), arcname=name)
            tmp.chmod(0o600)
            tmp.rename(target)
        keep = int(self.cfg.get("write", "keep_backups"))
        archives = sorted(target.parent.glob("case-memory-*.tar.gz"), reverse=True)
        for old in archives[keep:]:
            old.unlink()
        store.audit("backup", archive=target.name)
        return {"status": "ok", "archive": str(target), "bytes": target.stat().st_size}

    def restore(self, archive: Path, confirm: bool = False) -> dict:
        self._require_enabled()
        archive = archive.expanduser().resolve()
        if not confirm:
            return {"status": "dry_run", "detail": "pass --confirm to replace current memory (a backup is taken first)"}
        pre = self.backup()
        store = self.store
        with store.lock():
            staging = Path(tempfile.mkdtemp(prefix=".restore-", dir=str(store.root)))
            with tarfile.open(archive, "r:gz") as tar:
                for member in tar.getmembers():
                    name = Path(member.name)
                    if name.is_absolute() or ".." in name.parts or name.parts[0] not in BACKUP_MEMBERS \
                            or not (member.isfile() or member.isdir()):
                        shutil.rmtree(staging, ignore_errors=True)
                        raise MemoryError_(f"unsafe or unexpected archive member {member.name!r}")
                if hasattr(tarfile, "data_filter"):
                    tar.extractall(staging, filter="data")
                else:
                    tar.extractall(staging)
            if not (staging / "cases").exists():
                shutil.rmtree(staging, ignore_errors=True)
                raise MemoryError_("archive does not contain a cases/ directory")
            stamp = time.time_ns()
            for child in list(staging.iterdir()):
                dst = store.root / child.name
                old = store.root / f".old-{stamp}-{child.name}"
                if dst.exists():
                    dst.rename(old)
                child.rename(dst)
                if old.exists():
                    shutil.rmtree(old) if old.is_dir() else old.unlink()
            shutil.rmtree(staging, ignore_errors=True)
            rebuilt = self._rebuild()
            store.audit("restore", archive=archive.name)
        return {"status": "restored", "pre_restore_backup": pre.get("archive"), "rebuild": rebuilt}

    def export(self, out: Path, allow_outside: bool = False) -> dict:
        out = self._inside_workspace(out, allow_outside)
        ensure_dir(out.parent)
        opener = gzip.open if out.suffix == ".gz" else open
        count = 0
        with opener(out, "wt", encoding="utf-8") as handle:  # type: ignore[operator]
            handle.write(dumps({"type": "header", "schema_version": SCHEMA_VERSION, "exported_at": now_iso()}) + "\n")
            for path in self.store.iter_case_files():
                try:
                    doc = self.store.read_case(path.stem)
                except CorruptFile:
                    continue
                if not doc:
                    continue
                handle.write(dumps({"type": "case", "doc": doc,
                                    "verdict_history": self.store.read_verdicts(doc["key"])}) + "\n")
                count += 1
        out.chmod(0o600)
        self.store.audit("export", cases=count, file=out.name)
        return {"status": "ok", "file": str(out), "cases": count}

    def import_(self, path: Path) -> dict:
        self._require_enabled()
        opener = gzip.open if path.suffix == ".gz" else open
        imported, skipped, conflicts, invalid = 0, 0, [], 0
        self.store.init()
        with self.store.lock():
            self.store.recover()
            with opener(path, "rt", encoding="utf-8") as handle:  # type: ignore[operator]
                for line in handle:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        invalid += 1
                        continue
                    if row.get("type") != "case":
                        continue
                    doc = row["doc"]
                    if doc.get("integrity") != integrity_of(doc):
                        invalid += 1
                        continue
                    try:
                        existing = self.store.read_case(doc["key"])
                    except CorruptFile:
                        existing = None
                    if existing:
                        if existing["content_hash"] == doc["content_hash"]:
                            skipped += 1
                        else:
                            conflicts.append(doc["case_id"])
                        continue
                    self.store.commit(doc, None, None)
                    for event in row.get("verdict_history") or []:
                        self.store.append_verdict_event(doc["key"], event)
                    imported += 1
            self.store.audit("import", imported=imported, skipped=skipped, conflicts=len(conflicts))
        return {"status": "ok", "imported": imported, "skipped_identical": skipped,
                "conflicts_kept_existing": conflicts, "invalid": invalid}

    # ================================================================== reads

    def _safe(self, fn: Any, *args: Any) -> Any:
        try:
            return fn(*args)
        except CorruptFile as exc:
            self._read_warnings.append(f"skipped corrupt file {exc.path.name}")
            return None

    def _query_record(self, query: dict) -> tuple[dict, list[str]]:
        salt = self._salt_if_present()
        q = {k: v for k, v in query.items() if k in (
            "case_id", "source_system", "detection", "devices", "device", "users", "files", "processes",
            "network", "mitre", "behavior_tags")}
        if salt is None:
            q.pop("users", None)
        record, warnings = normalize_record(q, self.cfg.get("limits"), self.cfg.get("privacy"),
                                            salt or b"", lenient=True)
        return record, warnings

    def _candidates(self, record: dict, exclude_key: str | None, deadline: float | None,
                    recurrence: list | None = None) -> dict[str, dict]:
        found: dict[str, dict] = {}

        def add(posting: dict, weight: int, reason: str) -> None:
            key = posting["k"]
            if key == exclude_key:
                return
            slot = found.setdefault(key, {"posting": posting, "score": 0, "reasons": []})
            if reason not in slot["reasons"]:
                slot["reasons"].append(reason)
                slot["score"] += weight

        fps = fingerprints(record)
        for level in LEVELS:
            fp = fps.get(level)
            if not fp:
                continue
            agg = self._safe(self.store.read_fp, level, fp)
            if not agg:
                continue
            if recurrence is not None:
                recurrence.append({k: agg.get(k) for k in (
                    "level", "label", "occurrences", "first_seen", "last_seen", "unique_devices",
                    "unique_users", "verdicts", "fingerprint")})
            for posting in agg.get("recent", []):
                add(posting, LEVEL_WEIGHTS[level], f"{level} fingerprint")

        ents = sorted(index_entities(record), key=lambda e: -ENTITY_WEIGHTS.get(e[0], 1))
        ents = ents[: int(self.cfg.get("lookup", "max_entity_lookups"))]
        self._truncated = False
        for etype, value in ents:
            if deadline is not None and time.perf_counter() > deadline:
                self._truncated = True
                break
            agg = self._safe(self.store.read_entity, etype, value)
            for posting in (agg or {}).get("recent", []):
                add(posting, ENTITY_WEIGHTS.get(etype, 1), f"shared {etype}")
        return found

    def _refine(self, slots: list[dict], record: dict, docs: dict[str, dict | None], reads: int) -> int:
        """Classify candidates that share the detection rule but not a fingerprint because the
        current alert carries fewer attributes: if every current activity artifact is present in
        the prior case and covers at least half of it, it is the same activity. Bounded by `reads`
        case-file reads."""
        cur_exact = artifacts(record, generalize=False)
        cur_gen = artifacts(record, generalize=True)
        if not cur_exact:
            return reads
        cur_dev = set(device_identities(record))
        for slot in slots:
            r = slot["reasons"]
            if "detection fingerprint" not in r or "exact fingerprint" in r or "behavioral fingerprint" in r:
                continue
            key = slot["posting"]["k"]
            if key not in docs:
                if reads <= 0:
                    break
                docs[key] = self._safe(self.store.read_case, key)
                reads -= 1
            doc = docs[key]
            if not doc:
                continue
            past_gen = artifacts(doc["record"], generalize=True)
            if not cur_gen <= past_gen or len(cur_gen) * 2 < len(past_gen):
                continue
            past_exact = artifacts(doc["record"], generalize=False)
            if cur_dev & set(device_identities(doc["record"])) and cur_exact <= past_exact:
                slot["reasons"].append(SUBSET_EXACT)
                slot["score"] += LEVEL_WEIGHTS["exact"]
                slot["lacks"] = len(past_exact - cur_exact)
            else:
                slot["reasons"].append(SUBSET_BEHAVIORAL)
                slot["score"] += LEVEL_WEIGHTS["behavioral"]
                slot["lacks"] = len(past_gen - cur_gen)
        return reads

    @staticmethod
    def _match_type(reasons: list[str]) -> str:
        if "same case id" in reasons:
            return "same-case"
        if "exact fingerprint" in reasons or SUBSET_EXACT in reasons:
            return "exact"
        if "behavioral fingerprint" in reasons or SUBSET_BEHAVIORAL in reasons:
            return "behavioral"
        shared = [r[len("shared "):] for r in reasons if r.startswith("shared ")]
        if any(t not in CONTEXT_ENTITY_TYPES for t in shared):
            return "shared-indicator"
        if "shared related_case" in reasons or "explicitly linked" in reasons:
            return "related"
        if shared:
            return "same-context"
        return "detection-only"

    def _rank(self, found: dict[str, dict]) -> list[dict]:
        rows = []
        for slot in found.values():
            slot["match"] = self._match_type(slot["reasons"])
            rows.append(slot)
        rows.sort(key=lambda s: s["posting"].get("d") or "", reverse=True)
        rows.sort(key=lambda s: (-s["score"], MATCH_ORDER.index(s["match"])))
        return rows

    def lookup(self, query: dict, limit: int | None = None) -> dict:
        """SEARCH_CASE_HISTORY: bounded, deterministic historical lookup for a new alert."""
        start = time.perf_counter()
        before = dict(IO_STATS)
        self._read_warnings = []
        limit = min(int(limit or self.cfg.get("lookup", "max_results")), 25)
        base = {"notice": HISTORICAL_NOTICE, "matches": [], "recurrence": [], "flags": []}
        if not self.enabled:
            return dict(base, status="unavailable", reason="disabled in memory-config.json")
        if not self.store.exists():
            return dict(base, status="empty", stats={"elapsed_ms": _ms(start), **_io_delta(before)})
        record, warnings = self._query_record(query)
        budget = float(self.cfg.get("lookup", "time_budget_ms")) / 1000.0
        recurrence: list[dict] = []
        found = self._candidates(record, exclude_key=None, deadline=start + budget, recurrence=recurrence)

        if record.get("case_id"):
            key = case_key(record["source_system"], record["case_id"])
            doc = self._safe(self.store.read_case, key)
            if doc:
                posting = dict(posting_for(doc), k=key)
                slot = found.setdefault(key, {"posting": posting, "score": 0, "reasons": []})
                slot["reasons"].insert(0, "same case id")
                slot["score"] += 1000

        docs: dict[str, dict | None] = {}
        reads = int(self.cfg.get("lookup", "max_diff_reads"))
        reads = self._refine(self._rank(found)[: limit * 2], record, docs, reads)
        ranked = self._rank(found)
        current = artifacts(record, generalize=True)
        flags: list[str] = []
        matches = []
        for slot in ranked[:limit]:
            p = slot["posting"]
            item = {
                "case_id": p.get("id"), "source_system": p.get("src"), "match": slot["match"],
                "score": slot["score"], "reasons": slot["reasons"], "date": p.get("d"),
                "verdict": p.get("v"), "certainty": p.get("c"), "status": p.get("st"),
                "detection": p.get("det"), "devices": p.get("dev", []),
            }
            if slot.get("lacks"):
                item["current_lacks_attributes"] = slot["lacks"]
            if p.get("v") in MALICIOUS_VERDICTS:
                item["flag"] = "PRIOR_MALICIOUS"
            if p.get("v") in BENIGN_VERDICTS and "detection fingerprint" in slot["reasons"] and current \
                    and slot["match"] in ("shared-indicator", "same-context", "detection-only", "related"):
                key = p["k"]
                if key not in docs and reads > 0:
                    docs[key] = self._safe(self.store.read_case, key)
                    reads -= 1
                doc = docs.get(key)
                if doc:
                    past = artifacts(doc["record"], generalize=True)
                    new = sorted(current - past)
                    if new:
                        item["flag"] = "REASSESS_CHANGED_EVIDENCE"
                        item["new_in_current"] = new[:10]
                        item["missing_in_current"] = len(past - current)
            matches.append(item)

        for rec in recurrence:
            verdicts = rec.get("verdicts") or {}
            if any(v in verdicts for v in BENIGN_VERDICTS) and any(v in verdicts for v in MALICIOUS_VERDICTS):
                flags.append(f"CONFLICTING_HISTORY: {rec['level']} fingerprint has both benign and malicious "
                             f"verdicts {verdicts}")
        if any(m.get("flag") == "REASSESS_CHANGED_EVIDENCE" for m in matches):
            flags.append("REASSESS: evidence differs from a prior benign verdict; investigate the new artifacts")
        if any(m.get("flag") == "PRIOR_MALICIOUS" for m in matches):
            flags.append("PRIOR_MALICIOUS: related history includes malicious/suspicious verdicts")
        if matches and all(m["match"] == "detection-only" for m in matches):
            flags.append("DETECTION_NAME_ONLY: matches share only the detection rule, not the activity")

        stats = dict(elapsed_ms=_ms(start), **_io_delta(before))
        stats["truncated"] = self._truncated
        return dict(base, status="ok" if matches or recurrence else "no_match",
                    query=_query_summary(record), matches=matches, recurrence=recurrence, flags=flags,
                    stats=stats, warnings=warnings + self._read_warnings)

    def recurring(self, min_occurrences: int | None = None, level: str | None = None,
                  text: str | None = None, limit: int = 10) -> dict:
        """FIND_RECURRING_ALERTS: reads only recurring-alerts/summary.json."""
        start = time.perf_counter()
        summary = read_json(self.store.recurring_path) or {}
        min_occ = int(min_occurrences or summary.get("min_occurrences") or 2)
        rows = []
        for fp, entry in (summary.get("fingerprints") or {}).items():
            if entry["occurrences"] < min_occ or (level and entry["level"] != level):
                continue
            if text and text.casefold() not in (entry.get("label") or "").casefold():
                continue
            rows.append(dict(entry, fingerprint=fp))
        rows.sort(key=lambda r: (-r["occurrences"], r.get("last_seen") or ""))
        return {"status": "ok", "notice": HISTORICAL_NOTICE, "total": len(rows),
                "recurring": rows[: min(limit, 100)], "elapsed_ms": _ms(start)}

    def case_details(self, case_id: str, source_system: str | None = None,
                     fields: list[str] | None = None) -> dict:
        """GET_CASE_DETAILS: one case record (optionally a subset of fields)."""
        key = self._key(case_id, source_system)
        try:
            doc = self.store.read_case(key)
        except CorruptFile as exc:
            return {"status": "corrupt", "case_id": case_id, "detail": exc.reason}
        if not doc:
            return {"status": "not_found", "case_id": case_id}
        record = doc["record"]
        if fields:
            record = {k: v for k, v in record.items() if k in fields or k in ("case_id", "source_system")}
        return {"status": "ok", "notice": HISTORICAL_NOTICE, "case_id": doc["case_id"],
                "source_system": doc["source_system"], "revision": doc["revision"],
                "created_at": doc["created_at"], "updated_at": doc["updated_at"], "record": record,
                "fingerprints": doc["fingerprints"], "auto_related": doc.get("auto_related", []),
                "history": doc.get("history", [])[-10:]}

    def related(self, case_id: str, source_system: str | None = None, limit: int = 10) -> dict:
        """GET_RELATED_CASES: fingerprint, indicator and explicit links for a stored case."""
        start = time.perf_counter()
        self._read_warnings = []
        key = self._key(case_id, source_system)
        doc = self._safe(self.store.read_case, key)
        if not doc:
            return {"status": "not_found", "case_id": case_id}
        found = self._candidates(doc["record"], exclude_key=key, deadline=None)
        backlinks = self._safe(self.store.read_entity, "related_case", key) or {}
        for posting in backlinks.get("recent", []):
            slot = found.setdefault(posting["k"], {"posting": posting, "score": 0, "reasons": []})
            slot["reasons"].append("explicitly linked")
            slot["score"] += 30
        for rel in doc["record"].get("related_case_ids") or []:
            rkey = case_key(doc["source_system"], rel)
            rdoc = self._safe(self.store.read_case, rkey)
            posting = dict(posting_for(rdoc), k=rkey) if rdoc else {"k": rkey, "id": rel,
                                                                     "src": doc["source_system"]}
            slot = found.setdefault(rkey, {"posting": posting, "score": 0, "reasons": []})
            slot["reasons"].append("explicitly linked")
            slot["score"] += 30
        ranked = self._rank(found)[: min(limit, 50)]
        return {"status": "ok", "notice": HISTORICAL_NOTICE, "case_id": case_id,
                "related": [{"case_id": s["posting"].get("id"), "source_system": s["posting"].get("src"),
                             "match": s["match"], "reasons": s["reasons"], "date": s["posting"].get("d"),
                             "verdict": s["posting"].get("v"), "certainty": s["posting"].get("c"),
                             "devices": s["posting"].get("dev", [])} for s in ranked],
                "elapsed_ms": _ms(start), "warnings": self._read_warnings}

    def _fps_for(self, query: dict | None, case_id: str | None, source_system: str | None,
                 fingerprint: str | None, level: str | None) -> dict[str, str]:
        if fingerprint:
            levels = [level] if level else list(LEVELS)
            for lv in levels:
                if self._safe(self.store.read_fp, lv, fingerprint):
                    return {lv: fingerprint}
            return {}
        if case_id and not query:
            doc = self._safe(self.store.read_case, self._key(case_id, source_system))
            return {k: v for k, v in (doc or {}).get("fingerprints", {}).items() if k in LEVELS and v}
        record, _ = self._query_record(query or {})
        fps = fingerprints(record)
        return {k: fps[k] for k in LEVELS if fps.get(k)}

    def frequency(self, query: dict | None = None, case_id: str | None = None,
                  source_system: str | None = None, fingerprint: str | None = None,
                  level: str | None = None) -> dict:
        """GET_ALERT_FREQUENCY: occurrence statistics per fingerprint level."""
        start = time.perf_counter()
        self._read_warnings = []
        out = []
        for lv, fp in self._fps_for(query, case_id, source_system, fingerprint, level).items():
            if level and lv != level:
                continue
            agg = self._safe(self.store.read_fp, lv, fp)
            if agg:
                out.append({k: agg.get(k) for k in ("level", "label", "fingerprint", "occurrences", "first_seen",
                                                     "last_seen", "unique_devices", "unique_users", "verdicts")})
        return {"status": "ok" if out else "no_match", "notice": HISTORICAL_NOTICE, "frequency": out,
                "elapsed_ms": _ms(start), "warnings": self._read_warnings}

    def verdicts(self, query: dict | None = None, case_id: str | None = None,
                 source_system: str | None = None, fingerprint: str | None = None,
                 level: str | None = None, limit: int = 10) -> dict:
        """GET_HISTORICAL_VERDICTS: from verdict-history and fingerprint aggregates only;
        case files are never opened."""
        start = time.perf_counter()
        before = dict(IO_STATS)
        self._read_warnings = []
        if case_id and not query and not fingerprint:
            key = self._key(case_id, source_system)
            events = self.store.read_verdicts(key)
            return {"status": "ok" if events else "not_found", "notice": HISTORICAL_NOTICE, "case_id": case_id,
                    "events": events, "elapsed_ms": _ms(start), **_io_delta(before)}
        groups = []
        fps = self._fps_for(query, None, None, fingerprint, level)
        for lv, fp in fps.items():
            agg = self._safe(self.store.read_fp, lv, fp)
            if not agg:
                continue
            groups.append({"level": lv, "label": agg.get("label"), "occurrences": agg["occurrences"],
                           "verdicts": agg.get("verdicts"),
                           "recent": [{"case_id": p["id"], "date": p.get("d"), "verdict": p.get("v"),
                                       "certainty": p.get("c")} for p in agg.get("recent", [])[:limit]]})
        if query:
            record, _ = self._query_record(query)
            for etype, value in sorted(index_entities(record), key=lambda e: -ENTITY_WEIGHTS.get(e[0], 1))[:8]:
                if etype in CONTEXT_ENTITY_TYPES:
                    continue
                agg = self._safe(self.store.read_entity, etype, value)
                if agg:
                    groups.append({"entity": f"{etype}:{value}", "occurrences": agg["occurrences"],
                                   "verdicts": agg.get("verdicts"),
                                   "recent": [{"case_id": p["id"], "date": p.get("d"), "verdict": p.get("v"),
                                               "certainty": p.get("c")} for p in agg.get("recent", [])[:limit]]})
        return {"status": "ok" if groups else "no_match", "notice": HISTORICAL_NOTICE, "groups": groups,
                "elapsed_ms": _ms(start), **_io_delta(before), "warnings": self._read_warnings}

    def status(self) -> dict:
        store = self.store
        out: dict[str, Any] = {"enabled": self.enabled, "data_dir": str(store.root),
                               "schema_version": SCHEMA_VERSION}
        if not store.exists():
            out["status"] = "empty"
            return out
        try:
            manifest = store.read_manifest() or {}
        except CorruptFile as exc:
            return dict(out, status="degraded", detail=f"index.json corrupt ({exc.reason}); run rebuild")
        out.update(status="ok", cases=(manifest.get("counts") or {}).get("cases", 0),
                   updated_at=manifest.get("updated_at"), last_rebuild=manifest.get("last_rebuild"))
        for name in ("inbox", "journal"):
            folder = store.root / name
            out[f"{name}_pending"] = len(list(folder.glob("*.json"))) if folder.exists() else 0
        return out


def _query_summary(record: dict) -> dict:
    fps = fingerprints(record)
    return {
        "case_id": record.get("case_id"),
        "detection": (record.get("detection") or {}).get("name"),
        "fingerprints": {k: fps[k] for k in LEVELS if fps.get(k)},
        "entities": len(index_entities(record)),
    }

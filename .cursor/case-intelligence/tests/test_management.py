"""Unit and management tests: normalization, redaction, fingerprints, corrections,
crash recovery, corruption repair, retention, export/import, privacy, adapters, MCP."""

from __future__ import annotations

import json
import os
import stat
import unittest
from pathlib import Path

from helpers import STOP_HOOK, MCPClient, Workspace, WorkspaceTest, record

from caseintel.config import ConfigError, load_config
from caseintel.fingerprint import fingerprints
from caseintel.normalize import ValidationError, normalize_record
from caseintel.redact import redact
from caseintel.secops import draft_from_dedup
from caseintel.store import build_doc, case_key, integrity_of

LIMITS = {"max_evidence_items": 15, "max_text_chars": 600, "max_conclusion_chars": 2000,
          "max_list_items": 50, "max_command_line_chars": 2000}
PRIVACY = {"user_identity": "hash", "redact_secrets": True}


def norm(raw: dict, **kw):  # type: ignore[no-untyped-def]
    return normalize_record(raw, LIMITS, PRIVACY, b"k" * 32, **kw)


class RedactionTests(unittest.TestCase):
    def test_patterns(self) -> None:
        cases = {
            "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456' x": "abcdefghijklmnop",
            "net use \\\\srv\\c$ /user:admin /p:Sup3rS3cret": "Sup3rS3cret",
            "app.exe --password hunter2 --verbose": "hunter2",
            "https://user:pa55word@host.example/path": "pa55word",
            "export AWS_KEY=AKIAABCDEFGHIJKLMNOP": "AKIAABCDEFGHIJKLMNOP",
            "token=ghp_abcdefghijklmnopqrstuvwxyz0123456789": "ghp_abcdefghij",
            "$p = ConvertTo-SecureString 'P@ss1' -AsPlainText -Force": "P@ss1",
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N": "dozjgNryP4J3",
        }
        for text, secret in cases.items():
            out, count = redact(text)
            self.assertNotIn(secret, out, text)
            self.assertGreater(count, 0, text)

    def test_benign_text_unchanged_and_idempotent(self) -> None:
        text = "powershell -nop -w hidden -File C:\\temp\\a.ps1 -p 445"
        self.assertEqual(redact(text), (text, 0))
        once, _ = redact("pwd=abc123 run")
        self.assertEqual(redact(once), (once, 0))


class NormalizationTests(unittest.TestCase):
    def test_strict_validation_errors(self) -> None:
        bad = record(files=[{"sha256": "xyz"}], typo_field=1, verdict="evil")
        with self.assertRaises(ValidationError) as ctx:
            norm(bad)
        joined = " ".join(ctx.exception.errors)
        self.assertIn("files[0].sha256", joined)
        self.assertIn("typo_field", joined)
        self.assertIn("verdict", joined)

    def test_completed_requires_verdict_and_certainty(self) -> None:
        with self.assertRaises(ValidationError) as ctx:
            norm(record(verdict=None, certainty=None))
        self.assertEqual(len(ctx.exception.errors), 2)
        with self.assertRaises(ValidationError):
            norm(record(verdict="inconclusive", certainty="confirmed"))
        with self.assertRaises(ValidationError):
            norm(record(investigation_status=None))

    def test_nothing_is_invented(self) -> None:
        rec, _ = norm({"case_id": "1", "investigation_status": "completed", "verdict": "benign",
                       "certainty": "possible", "investigation_date": "2026-01-01"})
        self.assertEqual(set(rec), {"case_id", "source_system", "investigation_status", "investigation_date",
                                    "verdict", "certainty"})

    def test_original_identifiers_preserved(self) -> None:
        rec, _ = norm(record())
        self.assertEqual(rec["detection"]["name"], "Suspicious PowerShell Download Cradle")
        self.assertEqual(rec["devices"][0]["hostname"], "WS01.corp.local")
        self.assertEqual(rec["processes"][0]["path"], record()["processes"][0]["path"])

    def test_lenient_query_drops_verdict_and_bad_values(self) -> None:
        rec, warnings = norm({"verdict": "malicious", "files": [{"sha256": "nope"}],
                              "devices": [{"hostname": "ws1"}]}, lenient=True)
        self.assertNotIn("verdict", rec)
        self.assertNotIn("files", rec)
        self.assertTrue(warnings)

    def test_evidence_bounded(self) -> None:
        rec, warnings = norm(record(evidence_supporting=[f"e{i}" for i in range(40)],
                                    analyst_conclusion="x" * 5000))
        self.assertEqual(len(rec["evidence_supporting"]), 15)
        self.assertLess(len(rec["analyst_conclusion"]), 2100)
        self.assertTrue(any("truncated" in w for w in warnings))


class FingerprintTests(unittest.TestCase):
    def test_host_and_case_insensitivity(self) -> None:
        a, _ = norm(record())
        b, _ = norm(record(devices=[{"hostname": "ws01"}],
                           processes=[{**record()["processes"][0],
                                       "path": "c:/windows/system32/windowspowershell/v1.0/POWERSHELL.EXE"}]))
        self.assertEqual(fingerprints(a)["exact"], fingerprints(b)["exact"])

    def test_levels(self) -> None:
        a, _ = norm(record())
        other_host, _ = norm(record(devices=[{"hostname": "WS77"}]))
        fa, fo = fingerprints(a), fingerprints(other_host)
        self.assertNotEqual(fa["exact"], fo["exact"])
        self.assertEqual(fa["behavioral"], fo["behavioral"])
        self.assertEqual(fa["detection"], fo["detection"])

    def test_detection_only_record_has_no_activity_fingerprints(self) -> None:
        rec, _ = norm({"case_id": "1", "investigation_status": "incomplete",
                       "detection": {"name": "Rule", "source": "SIEM"}, "devices": ["h1"]})
        fps = fingerprints(rec)
        self.assertIsNone(fps["exact"])
        self.assertIsNone(fps["behavioral"])
        self.assertIsNotNone(fps["detection"])


class VerdictHistoryTests(WorkspaceTest):
    def test_correction_preserves_history(self) -> None:
        self.mem.update(record())
        out = self.mem.correct("1001", "google-secops", reason="New intel: updater domain hijacked",
                               analyst="tier3", verdict="malicious", certainty="likely")
        self.assertEqual(out["verdict_change"]["from"], "benign")
        events = self.mem.verdicts(case_id="1001", source_system="google-secops")["events"]
        self.assertEqual([e["verdict"] for e in events], ["benign", "malicious"])
        self.assertEqual(events[1]["previous"]["verdict"], "benign")
        self.assertEqual(events[1]["reason"], "New intel: updater domain hijacked")
        agg = self.mem.frequency(case_id="1001", source_system="google-secops")["frequency"]
        self.assertEqual(agg[0]["verdicts"], {"malicious": 1})

    def test_reingest_with_new_verdict_is_recorded_not_overwritten(self) -> None:
        self.mem.update(record())
        out = self.mem.update(record(verdict="suspicious", certainty="possible"))
        self.assertEqual(out["status"], "updated")
        self.assertEqual(out["verdict_change"], {"from": "benign", "to": "suspicious",
                                                 "detail": "previous verdict preserved in verdict history"})
        self.assertEqual(len(self.mem.verdicts(case_id="1001", source_system="google-secops")["events"]), 2)

    def test_incomplete_cannot_replace_completed(self) -> None:
        self.mem.update(record())
        out = self.mem.update(record(investigation_status="incomplete"))
        self.assertEqual(out["status"], "rejected")
        self.assertEqual(self.mem.case_details("1001", "google-secops")["record"]["verdict"], "benign")


class RecoveryTests(WorkspaceTest):
    def test_journal_replay_after_crash(self) -> None:
        self.mem.update(record())
        rec, _ = norm(record(case_id="2002", devices=[{"hostname": "WS02"}]))
        doc = build_doc(rec, None, "ingest")
        store = self.mem.store
        store._journal({"op": "put", "key": doc["key"], "new": doc, "old": None, "verdict_event": None})
        self.assertEqual(self.mem.case_details("2002", "google-secops")["status"], "not_found")
        self.mem.update(record(case_id="3003"))
        self.assertEqual(self.mem.case_details("2002", "google-secops")["status"], "ok")
        self.assertEqual(self.mem.status()["cases"], 3)
        self.assertEqual(self.mem.validate()["status"], "ok")

    def test_corrupt_case_restored_from_backup(self) -> None:
        self.mem.update(record())
        self.mem.backup()
        path = self.mem.store.case_path(case_key("google-secops", "1001"))
        path.write_text(path.read_text().replace("benign", "malicious"))
        report = self.mem.validate()
        self.assertEqual(report["status"], "errors")
        self.assertIn("integrity", report["corrupt"][0]["reason"])
        repaired = self.mem.validate(repair=True)
        self.assertEqual(repaired["repair"]["restored_from_backup"], [report["corrupt"][0]["file"]])
        self.assertEqual(self.mem.case_details("1001", "google-secops")["record"]["verdict"], "benign")
        self.assertEqual(self.mem.validate()["status"], "ok")

    def test_rebuild_reproduces_indexes(self) -> None:
        for i in range(12):
            self.mem.update(record(case_id=f"R{i}", devices=[{"hostname": f"H{i % 3}"}],
                                   investigation_date=f"2026-03-{i + 1:02d}T00:00:00Z"))
        before = self.mem.recurring()["recurring"]
        self.mem.store.recurring_path.unlink()
        for path in list((self.ws.home / "entities").rglob("*.json"))[:5]:
            path.unlink()
        self.assertEqual(self.mem.validate()["status"], "errors")
        result = self.mem.rebuild()
        self.assertEqual(result["cases"], 12)
        self.assertEqual(self.mem.recurring()["recurring"], before)
        self.assertEqual(self.mem.validate()["status"], "ok")

    def test_newer_schema_is_refused(self) -> None:
        self.mem.update(record())
        path = self.mem.store.case_path(case_key("google-secops", "1001"))
        doc = json.loads(path.read_text())
        doc["schema_version"] = 99
        doc["integrity"] = integrity_of(doc)
        path.write_text(json.dumps(doc))
        self.assertEqual(self.mem.case_details("1001", "google-secops")["status"], "corrupt")


class ManagementTests(WorkspaceTest):
    def test_delete_removes_case_and_postings(self) -> None:
        self.mem.update(record())
        self.mem.update(record(case_id="1002", devices=[{"hostname": "WS02"}]))
        self.assertEqual(self.ws.cli_json("delete", "--case-id", "1002", "--source-system",
                                          "google-secops")["status"], "dry_run")
        out = self.ws.cli_json("delete", "--case-id", "1002", "--source-system", "google-secops", "--confirm")
        self.assertEqual(out["status"], "deleted")
        freq = self.mem.frequency(query={"detection": record()["detection"]})["frequency"]
        self.assertEqual(freq[0]["occurrences"], 1)
        self.assertEqual(self.mem.verdicts(case_id="1002", source_system="google-secops")["status"], "not_found")
        self.assertEqual(self.mem.validate()["status"], "ok")
        audit = (self.ws.home / "audit.jsonl").read_text()
        self.assertIn('"op":"delete"', audit)
        self.assertNotIn("code-signing", audit)

    def test_prune_retention(self) -> None:
        self.mem.update(record(case_id="old", investigation_date="2020-01-01T00:00:00Z"))
        self.mem.update(record(case_id="new", investigation_date="2026-11-30T00:00:00Z",
                               devices=[{"hostname": "WS02"}]))
        dry = self.mem.prune(older_than_days=365)
        self.assertEqual((dry["status"], dry["would_delete"]), ("dry_run", 1))
        self.assertEqual(self.mem.prune(older_than_days=365, confirm=True)["deleted"], 1)
        self.assertEqual(self.mem.status()["cases"], 1)

    def test_export_import_roundtrip(self) -> None:
        self.mem.update(record())
        self.mem.correct("1001", "google-secops", reason="re-review", verdict="false_positive", certainty="likely")
        out = self.mem.export(self.ws.root / "exports" / "memory.jsonl.gz")
        self.assertEqual(out["cases"], 1)
        other = Workspace()
        self.addCleanup(other.cleanup)
        mem2 = other.memory()
        result = mem2.import_(self.ws.root / "exports" / "memory.jsonl.gz")
        self.assertEqual(result["imported"], 1)
        self.assertEqual(len(mem2.verdicts(case_id="1001", source_system="google-secops")["events"]), 2)
        self.assertEqual(mem2.import_(self.ws.root / "exports" / "memory.jsonl.gz")["skipped_identical"], 1)

    def test_export_outside_workspace_refused(self) -> None:
        self.mem.update(record())
        proc = self.ws.cli("export", "/tmp/outside-export.jsonl")
        self.assertEqual(proc.returncode, 3)
        self.assertIn("outside the workspace", proc.stdout)

    def test_backup_restore(self) -> None:
        self.mem.update(record())
        archive = self.mem.backup()["archive"]
        self.mem.update(record(case_id="later", devices=[{"hostname": "WS09"}]))
        self.assertEqual(self.mem.restore(Path(archive))["status"], "dry_run")
        out = self.mem.restore(Path(archive), confirm=True)
        self.assertEqual(out["status"], "restored")
        self.assertEqual(self.mem.status()["cases"], 1)
        self.assertEqual(self.mem.case_details("later", "google-secops")["status"], "not_found")

    def test_defer_and_stop_hook_followup_on_rejection(self) -> None:
        out = self.mem.update(record(), defer=True)
        self.assertEqual(out["status"], "queued")
        (self.ws.home / "inbox" / "999.json").write_text(json.dumps({"record": {"case_id": "bad"}}))
        hook = self.ws.hook(STOP_HOOK, {"loop_count": 0})
        reply = json.loads(hook.stdout)
        self.assertIn("rejected", reply["followup_message"])
        self.assertEqual(self.mem.case_details("1001", "google-secops")["status"], "ok")
        self.assertTrue((self.ws.home / "inbox" / "rejected" / "999.errors.txt").exists())
        again = self.ws.hook(STOP_HOOK, {"loop_count": 1})
        self.assertEqual(again.stdout.strip(), "{}")


class SecurityTests(WorkspaceTest):
    def test_file_permissions_private(self) -> None:
        self.mem.update(record())
        path = self.mem.store.case_path(case_key("google-secops", "1001"))
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.ws.home / ".salt").stat().st_mode), 0o600)

    def test_users_hashed_by_default_and_searchable(self) -> None:
        self.mem.update(record())
        stored = json.loads(self.mem.store.case_path(case_key("google-secops", "1001")).read_text())
        users = stored["record"]["users"]
        self.assertTrue(users and all(u.startswith("u:") and "jdoe" not in u for u in users), users)
        result = self.mem.lookup({"users": ["corp\\JDOE"]})
        self.assertEqual(result["matches"][0]["reasons"], ["shared user"])

    def test_user_identity_omit(self) -> None:
        ws = Workspace(privacy={"user_identity": "omit", "redact_secrets": True})
        self.addCleanup(ws.cleanup)
        mem = ws.memory()
        mem.update(record())
        self.assertNotIn("users", mem.case_details("1001", "google-secops")["record"])

    def test_data_dir_outside_workspace_refused(self) -> None:
        cfg = json.loads((self.ws.home / "memory-config.json").read_text())
        cfg["data_dir"] = "/tmp/elsewhere"
        self.ws.write_config(cfg)
        os.environ["CASE_INTEL_WORKSPACE"] = str(self.ws.root)
        try:
            with self.assertRaises(ConfigError):
                load_config(self.ws.home)
        finally:
            os.environ.pop("CASE_INTEL_WORKSPACE", None)

    def test_secrets_never_persisted(self) -> None:
        proc = record(processes=[{"path": "C:\\x\\tool.exe",
                                  "command_line": "tool.exe --password S3cr3tValue! -k AKIAABCDEFGHIJKLMNOP"}])
        out = self.mem.update(proc)
        self.assertTrue(any("redacted" in w for w in out["warnings"]))
        blob = "".join(p.read_text() for p in self.ws.home.rglob("*.json*") if p.is_file())
        self.assertNotIn("S3cr3tValue", blob)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", blob)


class AdapterAndMCPTests(WorkspaceTest):
    def test_secops_draft(self) -> None:
        dedup = {
            "ok": True,
            "case": {"id": 4242, "title": "Malware on host"},
            "alerts": [{"identifier": "ALERT-1", "name": "Mimikatz Detected", "device_product": "Defender"}],
            "entities": [
                {"type": "HOSTNAME", "identifier": "FIN-LT-07"},
                {"type": "FILEHASH", "identifier": "C" * 64},
                {"type": "ADDRESS", "identifier": "203.0.113.9"},
                {"type": "USERUNIQNAME", "identifier": "fin\\bob"},
                {"type": "EMAILSUBJECT", "identifier": "ignored"},
            ],
            "events": [{"facts": [
                {"value": "C:\\Users\\bob\\m.exe", "udm_paths": ["target.process.file.full_path"]},
                {"value": "m.exe privilege::debug", "udm_paths": ["target.process.command_line"]},
                {"value": "C:\\Windows\\explorer.exe", "udm_paths": ["principal.process.file.full_path"]},
            ]}],
        }
        draft, notes = draft_from_dedup(dedup)
        self.assertEqual(draft["case_id"], "4242")
        self.assertEqual(draft["detection"], {"name": "Mimikatz Detected", "source": "Defender",
                                              "alert_ids": ["ALERT-1"]})
        self.assertNotIn("verdict", draft)
        self.assertEqual(draft["investigation_status"], "incomplete")
        self.assertEqual(draft["processes"][0]["parent_path"], "C:\\Windows\\explorer.exe")
        self.assertEqual(draft["files"], [{"sha256": "c" * 64}])
        out = self.mem.update(draft)
        self.assertEqual(out["status"], "created")

    def test_mcp_tool_surface(self) -> None:
        client = MCPClient(self.ws)
        init = client.request("initialize", {"protocolVersion": "2025-03-26"})
        self.assertEqual(init["result"]["protocolVersion"], "2025-03-26")
        names = [t["name"] for t in client.request("tools/list")["result"]["tools"]]
        self.assertEqual(names, ["SEARCH_CASE_HISTORY", "FIND_RECURRING_ALERTS", "GET_CASE_DETAILS",
                                 "GET_RELATED_CASES", "GET_ALERT_FREQUENCY", "GET_HISTORICAL_VERDICTS",
                                 "UPDATE_CASE_MEMORY", "REBUILD_MEMORY_INDEX"])
        self.assertFalse(client.call("UPDATE_CASE_MEMORY", {"record": record()})["isError"])
        bad = client.call("UPDATE_CASE_MEMORY", {"record": {"case_id": "x"}})
        self.assertTrue(bad["isError"])
        hit = client.call("SEARCH_CASE_HISTORY", {"detection_name": "Suspicious PowerShell Download Cradle",
                                                  "detection_source": "CrowdStrike Falcon",
                                                  "hashes": ["a" * 64], "hostnames": ["ws01"]})
        self.assertIn("case 1001", hit["content"][0]["text"])
        for tool, args in (("FIND_RECURRING_ALERTS", {}), ("GET_RELATED_CASES", {"case_id": "1001"}),
                           ("GET_ALERT_FREQUENCY", {"hashes": ["a" * 64]}),
                           ("GET_HISTORICAL_VERDICTS", {"case_id": "1001", "source_system": "google-secops"}),
                           ("REBUILD_MEMORY_INDEX", {})):
            self.assertFalse(client.call(tool, args)["isError"], tool)
        self.assertEqual(client.request("nope")["error"]["code"], -32601)
        client.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)

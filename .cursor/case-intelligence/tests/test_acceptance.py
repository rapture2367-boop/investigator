"""Acceptance tests 1-9 from the case memory requirements.

"Restart" and "new session" are separate OS processes (fresh interpreter, no
shared state), which is what a Cursor restart or new conversation amounts to
for this subsystem.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import unittest
from unittest import mock

from helpers import (
    SESSION_HOOK,
    STOP_HOOK,
    MCPClient,
    Workspace,
    WorkspaceTest,
    record,
)

import caseintel.memory as memory_mod
import caseintel.store as store_mod


class T1RemembersAcrossRestart(WorkspaceTest):
    def test_cli_process_restart(self) -> None:
        path = self.ws.write_json("rec.json", record())
        self.assertEqual(self.ws.cli("update", str(path)).returncode, 0)
        details = self.ws.cli_json("case", "--case-id", "1001", "--source-system", "google-secops")
        self.assertEqual(details["status"], "ok")
        self.assertEqual(details["record"]["verdict"], "benign")
        self.assertEqual(details["record"]["detection"]["name"], "Suspicious PowerShell Download Cradle")

    def test_mcp_server_restart(self) -> None:
        client = MCPClient(self.ws)
        client.request("initialize", {"protocolVersion": "2024-11-05"})
        client.notify("notifications/initialized")
        out = client.call("UPDATE_CASE_MEMORY", {"record": record()})
        self.assertFalse(out["isError"], out)
        client.close()

        client = MCPClient(self.ws)
        client.request("initialize", {})
        out = client.call("GET_CASE_DETAILS", {"case_id": "1001", "source_system": "google-secops"})
        client.close()
        self.assertEqual(json.loads(out["content"][0]["text"])["record"]["verdict"], "benign")


class T2IdenticalAlertNewSession(WorkspaceTest):
    def test_exact_match_in_new_process(self) -> None:
        self.ws.cli("update", str(self.ws.write_json("rec.json", record())))
        query = record(case_id="2002", verdict=None, certainty=None, investigation_status=None)
        out = self.ws.cli_json("lookup", "--from-record", str(self.ws.write_json("q.json", query)))
        self.assertEqual(out["matches"][0]["case_id"], "1001")
        self.assertEqual(out["matches"][0]["match"], "exact")
        self.assertNotIn("flag", out["matches"][0])

    def test_identical_alert_with_partial_attributes(self) -> None:
        self.ws.cli("update", str(self.ws.write_json("rec.json", record())))
        base = record()
        out = self.ws.cli_json(
            "lookup", "--case-id", "2003", "--source-system", "google-secops",
            "--detection", base["detection"]["name"], "--provider", base["detection"]["source"],
            "--host", "ws01", "--hash", "a" * 64, "--file-path", base["files"][0]["path"],
            "--process-path", base["processes"][0]["path"], "--cmdline", base["processes"][0]["command_line"],
            "--domain", base["network"]["domains"][0])
        top = out["matches"][0]
        self.assertEqual((top["case_id"], top["match"]), ("1001", "exact"))
        self.assertGreater(top["current_lacks_attributes"], 0)
        self.assertNotIn("flag", top)

    def test_sparse_alert_is_not_called_same_activity(self) -> None:
        self.ws.cli("update", str(self.ws.write_json("rec.json", record())))
        base = record()
        out = self.ws.cli_json(
            "lookup", "--detection", base["detection"]["name"], "--provider", base["detection"]["source"],
            "--hash", "a" * 64)
        top = out["matches"][0]
        self.assertEqual((top["case_id"], top["match"]), ("1001", "shared-indicator"))
        self.assertNotIn("current_lacks_attributes", top)


class T3RelatedAlertsOtherDevices(WorkspaceTest):
    def test_behavioral_match_and_device_spread(self) -> None:
        self.mem.update(record())
        other = record(case_id="1002", devices=[{"hostname": "WS02"}], users=["CORP\\asmith"],
                       files=[{"path": "C:\\Users\\asmith\\AppData\\Local\\Temp\\upd.ps1", "sha256": "a" * 64}],
                       processes=[{**record()["processes"][0],
                                   "command_line": "powershell -nop -w hidden -File "
                                                   "C:\\Users\\asmith\\AppData\\Local\\Temp\\upd.ps1"}],
                       investigation_date="2026-11-05T09:00:00Z")
        query = {k: v for k, v in other.items() if k not in ("verdict", "certainty")}
        result = self.mem.lookup(query)
        top = result["matches"][0]
        self.assertEqual((top["case_id"], top["match"]), ("1001", "behavioral"))
        self.assertNotIn("flag", top)

        stored = self.mem.update(other)
        self.assertIn({"case_id": "1001", "source_system": "google-secops", "match": "behavioral",
                       "score": stored["related"][0]["score"]}, stored["related"])
        recurring = self.mem.recurring(level="behavioral")["recurring"]
        self.assertEqual(recurring[0]["occurrences"], 2)
        self.assertEqual(recurring[0]["unique_devices"], 2)
        self.assertEqual(recurring[0]["unique_users"], 2)
        self.assertEqual(self.mem.recurring(level="exact")["total"], 0)
        related = self.mem.related("1002", "google-secops")["related"]
        self.assertEqual(related[0]["case_id"], "1001")


class T4VerdictsWithoutCaseFiles(WorkspaceTest):
    def test_no_case_file_is_read(self) -> None:
        for i, verdict in enumerate(["benign", "benign", "malicious"]):
            self.mem.update(record(case_id=f"30{i}", verdict=verdict,
                                   devices=[{"hostname": f"HOST{i}"}],
                                   investigation_date=f"2026-10-0{i + 1}T00:00:00Z"))
        read_paths: list[str] = []
        real = store_mod.read_json

        def spy(path):  # type: ignore[no-untyped-def]
            read_paths.append(str(path))
            return real(path)

        with mock.patch.object(store_mod, "read_json", spy), mock.patch.object(memory_mod, "read_json", spy):
            query = {"detection": record()["detection"]}
            result = self.mem.verdicts(query=query)
            by_case = self.mem.verdicts(case_id="302", source_system="google-secops")
        self.assertEqual(result["groups"][0]["verdicts"], {"benign": 2, "malicious": 1})
        self.assertEqual(by_case["events"][0]["verdict"], "malicious")
        self.assertTrue(read_paths)
        self.assertFalse([p for p in read_paths if "/cases/" in p], read_paths)


class T5ChangedEvidenceOnBenignAlert(WorkspaceTest):
    def test_reassess_flag_lists_new_artifacts(self) -> None:
        self.mem.update(record())
        changed = record(case_id="5005",
                         files=[{"path": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\upd.ps1", "sha256": "b" * 64}],
                         network={"domains": ["updates.corp-it.example", "cdn-delivery.bad.example"]})
        query = {k: v for k, v in changed.items() if k not in ("verdict", "certainty")}
        result = self.mem.lookup(query)
        top = result["matches"][0]
        self.assertEqual(top["case_id"], "1001")
        self.assertEqual(top["flag"], "REASSESS_CHANGED_EVIDENCE")
        self.assertIn("sha256:" + "b" * 64, top["new_in_current"])
        self.assertIn("domain:cdn-delivery.bad.example", top["new_in_current"])
        self.assertTrue(any(f.startswith("REASSESS") for f in result["flags"]))

    def test_shared_indicator_under_other_detection_is_not_reassessed(self) -> None:
        self.mem.update(record())
        query = {"detection": {"name": "Unrelated rule", "source": "Proxy"}, "files": [{"sha256": "a" * 64}],
                 "network": {"domains": ["new.bad.example"]}}
        top = self.mem.lookup(query)["matches"][0]
        self.assertEqual(top["match"], "shared-indicator")
        self.assertNotIn("flag", top)

    def test_unchanged_evidence_is_not_flagged(self) -> None:
        self.mem.update(record())
        same = {k: v for k, v in record(case_id="5006").items() if k not in ("verdict", "certainty")}
        result = self.mem.lookup(same)
        self.assertNotIn("flag", result["matches"][0])


class T6DuplicatesDoNotInflate(WorkspaceTest):
    def test_reprocessing_same_case(self) -> None:
        path = self.ws.write_json("rec.json", record(detection={**record()["detection"], "alert_ids": ["al-1"]}))
        statuses = [self.ws.cli_json("update", str(path))["status"] for _ in range(3)]
        self.assertEqual(statuses, ["created", "duplicate", "duplicate"])

        inbox = self.ws.home / "inbox"
        for i in range(2):
            (inbox / f"{i}.json").write_text(json.dumps({"record": json.loads(path.read_text())}))
        self.assertEqual(self.ws.hook(STOP_HOOK, {"loop_count": 0}).stdout.strip(), "{}")

        revised = json.loads(path.read_text())
        revised["analyst_conclusion"] = "Corporate IT updater; confirmed with IT change ticket."
        self.assertEqual(self.ws.cli_json("update", str(self.ws.write_json("rev.json", revised)))["status"],
                         "updated")

        freq = self.ws.cli_json("frequency", "--case-id", "1001", "--source-system", "google-secops")
        self.assertEqual({f["level"]: f["occurrences"] for f in freq["frequency"]},
                         {"exact": 1, "behavioral": 1, "detection": 1})
        self.assertEqual(self.ws.cli_json("status")["cases"], 1)

        clash = record(case_id="9999", detection={**record()["detection"], "alert_ids": ["al-1"]})
        out = self.ws.cli_json("update", str(self.ws.write_json("clash.json", clash)))
        self.assertEqual(out["status"], "rejected")
        self.assertEqual(self.ws.cli_json("status")["cases"], 1)


class T7LargeCollectionStartup(unittest.TestCase):
    N = int(os.environ.get("CASE_MEMORY_TEST_N", "3000"))

    def _startup_ms(self, ws: Workspace) -> dict:
        def timed(fn, repeats=5):  # type: ignore[no-untyped-def]
            samples = []
            for _ in range(repeats):
                t0 = time.perf_counter()
                fn()
                samples.append((time.perf_counter() - t0) * 1000)
            return sorted(samples)[repeats // 2]

        def mcp_init() -> None:
            client = MCPClient(ws)
            client.request("initialize", {})
            client.request("tools/list")
            client.close()

        return {
            "session_hook": timed(lambda: ws.hook(SESSION_HOOK, {})),
            "stop_hook": timed(lambda: ws.hook(STOP_HOOK, {"loop_count": 0})),
            "cli_status": timed(lambda: ws.cli("status")),
            "mcp_init": timed(mcp_init),
        }

    def test_startup_independent_of_collection_size(self) -> None:
        empty, large = Workspace(), Workspace()
        self.addCleanup(empty.cleanup)
        self.addCleanup(large.cleanup)
        mem = large.memory()
        for i in range(self.N):
            mem.update(record(case_id=f"L{i}", devices=[{"hostname": f"HOST{i % 400}"}],
                              detection={"name": f"Rule {i % 60}", "source": "EDR"},
                              files=[{"sha256": f"{i % 700:064x}"}], network={"ips": [f"10.9.{i % 250}.{i % 200 + 1}"]},
                              processes=[{"path": f"C:\\Tools\\tool{i % 90}.exe"}],
                              investigation_date=f"2026-0{1 + i % 9}-1{i % 9}T00:00:00Z"))
        base, big = self._startup_ms(empty), self._startup_ms(large)
        print(f"\nstartup ms (median) empty={base} with_{self.N}_cases={big}")
        for key in base:
            self.assertLess(big[key], base[key] * 1.5 + 40, (key, base, big))


class T8UnavailableMemoryDoesNotBlock(WorkspaceTest):
    def _lookup(self) -> subprocess.CompletedProcess:
        return self.ws.cli("lookup", "--detection", "X", "--host", "ws01")

    def test_disabled(self) -> None:
        cfg = json.loads((self.ws.home / "memory-config.json").read_text())
        cfg["enabled"] = False
        self.ws.write_config(cfg)
        proc = self._lookup()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("unavailable", proc.stdout)

    def test_corrupt_config(self) -> None:
        (self.ws.home / "memory-config.json").write_text("{not json")
        proc = self._lookup()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("continue the investigation without historical context", proc.stdout)
        hook = self.ws.hook(STOP_HOOK, {"loop_count": 0})
        self.assertEqual((hook.returncode, hook.stdout.strip()), (0, "{}"))
        hook = self.ws.hook(SESSION_HOOK, {})
        self.assertEqual((hook.returncode, hook.stdout.strip()), (0, "{}"))

    def test_unreadable_data(self) -> None:
        self.mem.update(record())
        if os.geteuid() == 0:
            self.skipTest("root ignores file permissions")
        for sub in ("alert-fingerprints", "entities", "cases"):
            (self.ws.home / sub).chmod(0)
        proc = self._lookup()
        self.assertEqual(proc.returncode, 0)
        self.assertIn("unavailable", proc.stdout)

    def test_corrupt_index_files_are_skipped(self) -> None:
        self.mem.update(record())
        for agg in (self.ws.home / "alert-fingerprints").rglob("*.json"):
            if not agg.name.endswith(".postings.json"):
                agg.write_text("garbage")
        result = self.mem.lookup({"detection": record()["detection"], "devices": [{"hostname": "WS01"}]})
        self.assertIn(result["status"], ("ok", "no_match"))
        self.assertTrue(any("corrupt" in w for w in result["warnings"]))

    def test_busy_writer_queues_instead_of_blocking(self) -> None:
        cfg = json.loads((self.ws.home / "memory-config.json").read_text())
        cfg["write"]["lock_timeout_s"] = 0.3
        self.ws.write_config(cfg)
        mem = self.ws.memory()
        mem.store.init()
        with mem.store.lock():
            t0 = time.perf_counter()
            proc = self.ws.cli("--json", "update", str(self.ws.write_json("r.json", record())))
            elapsed = time.perf_counter() - t0
        self.assertEqual(json.loads(proc.stdout)["status"], "queued")
        self.assertLess(elapsed, 5)
        self.assertEqual(self.ws.hook(STOP_HOOK, {"loop_count": 0}).returncode, 0)
        self.assertEqual(self.mem.case_details("1001", "google-secops")["status"], "ok")

    def test_mcp_lookup_when_disabled(self) -> None:
        cfg = json.loads((self.ws.home / "memory-config.json").read_text())
        cfg["enabled"] = False
        self.ws.write_config(cfg)
        client = MCPClient(self.ws)
        client.request("initialize", {})
        out = client.call("SEARCH_CASE_HISTORY", {"detection_name": "X"})
        client.close()
        self.assertFalse(out["isError"])
        self.assertIn("unavailable", out["content"][0]["text"])


class T9HistoryIsNotCurrentEvidence(WorkspaceTest):
    def test_query_verdict_is_ignored_and_notice_present(self) -> None:
        self.mem.update(record())
        query = record(case_id="9001", verdict="malicious", certainty="confirmed")
        result = self.mem.lookup(query)
        self.assertIn("not evidence for the current alert", result["notice"])
        self.assertEqual(result["matches"][0]["verdict"], "benign")
        text = self.ws.cli("lookup", "--from-record", str(self.ws.write_json("q.json", query))).stdout
        self.assertTrue(text.startswith("HISTORICAL CONTEXT ONLY"))
        self.assertNotIn("code-signing", text)

    def test_new_case_does_not_inherit_prior_verdict(self) -> None:
        self.mem.update(record())
        out = self.mem.update(record(case_id="9002", investigation_status="incomplete"))
        self.assertEqual(out["related"][0]["match"], "exact")
        stored = self.mem.case_details("9002", "google-secops")["record"]
        self.assertIsNone(stored["verdict"])
        self.assertIsNone(stored["certainty"])

    def test_detection_name_alone_is_not_identical_activity(self) -> None:
        self.mem.update(record())
        other = {"detection": record()["detection"], "devices": [{"hostname": "SRV9"}],
                 "processes": [{"path": "C:\\Windows\\System32\\rundll32.exe"}]}
        result = self.mem.lookup(other)
        self.assertEqual(result["matches"][0]["match"], "detection-only")
        self.assertIn("DETECTION_NAME_ONLY", " ".join(result["flags"]))

    def test_incomplete_investigation_gets_no_verdict(self) -> None:
        out = self.mem.update(record(case_id="9003", investigation_status="incomplete"))
        self.assertTrue(any("verdict" in w for w in out["warnings"]))
        self.assertEqual(self.mem.verdicts(case_id="9003", source_system="google-secops")["status"], "not_found")


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Benchmark the case memory with a synthetic historical collection.

  python3 .cursor/case-intelligence/tests/bench.py --cases 10000 --out bench.json

Measures startup, lookup latency, filesystem I/O per operation, context tokens
added, and the overhead added to one investigation (lookup + update).
"""

from __future__ import annotations

import argparse
import json
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path

from helpers import HOME, SESSION_HOOK, STOP_HOOK, MCPClient, Workspace

from caseintel import render
from caseintel.fsutil import IO_STATS, reset_io_stats

PROVIDERS = ["CrowdStrike Falcon", "Microsoft Defender", "SentinelOne", "Google SecOps YARA-L", "Zscaler"]
VERDICTS = (["benign"] * 40 + ["false_positive"] * 30 + ["suspicious"] * 8 + ["malicious"] * 7
            + ["inconclusive"] * 15)
CERT = {"benign": "confirmed", "false_positive": "likely", "suspicious": "possible", "malicious": "confirmed",
        "inconclusive": "inconclusive"}


def pct(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return round(ordered[min(len(ordered) - 1, int(len(ordered) * p))], 3)


def summary(values: list[float]) -> dict:
    return {"p50": pct(values, 0.5), "p95": pct(values, 0.95), "max": round(max(values), 3), "n": len(values)}


class Synth:
    def __init__(self, seed: int = 7) -> None:
        self.r = random.Random(seed)
        self.rules = [(PROVIDERS[i % len(PROVIDERS)], f"Detection rule {i:03d}") for i in range(150)]
        self.rule_w = [1.0 / (i + 1) for i in range(len(self.rules))]
        self.hosts = [f"WKS-{i:05d}" for i in range(1500)]
        self.hashes = [f"{self.r.getrandbits(256):064x}" for _ in range(3000)]
        self.procs = [f"C:\\Program Files\\Vendor{i % 40}\\app{i}.exe" for i in range(300)]
        self.domains = [f"svc{i}.example{i % 50}.com" for i in range(2000)]

    def case(self, i: int) -> dict:
        r = self.r
        provider, name = r.choices(self.rules, self.rule_w)[0]
        proc = r.choice(self.procs)
        user = f"CORP\\user{r.randrange(800)}"
        verdict = r.choice(VERDICTS)
        rec = {
            "case_id": f"C{i:06d}", "source_system": "google-secops", "investigation_status": "completed",
            "investigation_date": f"2026-{1 + i % 11:02d}-{1 + i % 28:02d}T{i % 24:02d}:00:00Z",
            "detection": {"name": name, "source": provider, "alert_ids": [f"AL-{i:07d}"]},
            "devices": [{"hostname": r.choice(self.hosts)}], "users": [user],
            "files": [{"sha256": r.choice(self.hashes)}],
            "processes": [{"path": proc, "command_line": f"\"{proc}\" --task {r.randrange(5)} "
                                                         f"--id {r.getrandbits(128):032x}"}],
            "network": {"domains": r.sample(self.domains, r.randrange(0, 3))},
            "mitre": [r.choice(["T1059.001", "T1105", "T1003.001", "T1071.001", "T1547.001"])],
            "verdict": verdict, "certainty": CERT[verdict],
            "evidence_supporting": ["Process signed by vendor", "No outbound to rare domains"],
            "analyst_conclusion": "Synthetic benchmark case.",
        }
        return rec


def median_ms(fn, repeats: int = 7) -> float:  # type: ignore[no-untyped-def]
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000)
    return round(statistics.median(samples), 2)


def startup(ws: Workspace) -> dict:
    def mcp() -> None:
        c = MCPClient(ws)
        c.request("initialize", {})
        c.request("tools/list")
        c.close()

    return {
        "python_interpreter_baseline": median_ms(lambda: subprocess.run([sys.executable, "-c", "pass"])),
        "sessionStart_hook": median_ms(lambda: ws.hook(SESSION_HOOK, {})),
        "stop_hook_empty_inbox": median_ms(lambda: ws.hook(STOP_HOOK, {"loop_count": 0})),
        "cli_status": median_ms(lambda: ws.cli("status")),
        "mcp_initialize_and_list": median_ms(mcp),
    }


def tokens(text: str) -> int:
    return round(len(text) / 4)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=10000)
    ap.add_argument("--samples", type=int, default=300)
    ap.add_argument("--out")
    args = ap.parse_args()

    ws = Workspace(fsync=True)
    try:
        mem = ws.memory()
        synth = Synth()
        out: dict = {"cases": args.cases, "fsync": True, "python": sys.version.split()[0]}
        out["startup_ms_empty"] = startup(ws)

        update_ms, files_w, bytes_w = [], [], []
        records = []
        t_ingest = time.perf_counter()
        for i in range(args.cases):
            rec = synth.case(i)
            records.append(rec)
            reset_io_stats()
            t0 = time.perf_counter()
            res = mem.update(rec)
            update_ms.append((time.perf_counter() - t0) * 1000)
            files_w.append(IO_STATS["writes"])
            bytes_w.append(IO_STATS["write_bytes"])
            assert res["status"] == "created", res
        out["ingest"] = {"total_s": round(time.perf_counter() - t_ingest, 1), "update_ms": summary(update_ms),
                         "files_written_per_update": summary(files_w), "bytes_written_per_update": summary(bytes_w)}
        out["startup_ms_with_cases"] = startup(ws)

        r = random.Random(11)
        queries = {
            "exact_hit": lambda: {k: v for k, v in dict(r.choice(records), case_id="Q").items()
                                  if k not in ("verdict", "certainty")},
            "behavioral_hit_other_device": lambda: {k: v for k, v in dict(
                r.choice(records), case_id="Q", devices=[{"hostname": "NEW-HOST"}]).items()
                if k not in ("verdict", "certainty")},
            "indicator_only_hit": lambda: {"files": [{"sha256": r.choice(synth.hashes)}],
                                           "detection": {"name": "Unseen rule", "source": "X"}},
            "miss": lambda: {"detection": {"name": f"Never seen {r.random()}", "source": "Y"},
                             "files": [{"sha256": f"{r.getrandbits(256):064x}"}],
                             "devices": [{"hostname": f"NOPE-{r.randrange(10**6)}"}]},
        }
        out["lookup"] = {}
        sample_text = {}
        for name, make in queries.items():
            lat, reads, rbytes, toks = [], [], [], []
            for _ in range(args.samples):
                q = make()
                res = mem.lookup(q)
                lat.append(res["stats"]["elapsed_ms"])
                reads.append(res["stats"]["files_read"])
                rbytes.append(res["stats"]["bytes_read"])
                text = render.lookup(res)
                toks.append(tokens(text))
                sample_text[name] = text
            out["lookup"][name] = {"latency_ms": summary(lat), "files_read": summary(reads),
                                   "bytes_read": summary(rbytes), "context_tokens": summary(toks)}

        qfile = ws.write_json("q.json", queries["exact_hit"]())
        out["lookup_cli_end_to_end_ms"] = median_ms(lambda: ws.cli("lookup", "--from-record", str(qfile)), 9)

        reset_io_stats()
        v = mem.verdicts(query={"detection": records[0]["detection"]})
        out["historical_verdicts"] = {"elapsed_ms": v["elapsed_ms"], "files_read": v["files_read"],
                                      "bytes_read": v["bytes_read"], "context_tokens": tokens(render.verdicts(v))}
        rec_t0 = time.perf_counter()
        rec = mem.recurring(limit=10)
        out["recurring_top10"] = {"elapsed_ms": round((time.perf_counter() - rec_t0) * 1000, 2),
                                  "total_recurring": rec["total"],
                                  "context_tokens": tokens(render.recurring(rec))}

        inv = []
        for i in range(50):
            rec_i = synth.case(args.cases + i)
            t0 = time.perf_counter()
            mem.lookup({k: v for k, v in rec_i.items() if k not in ("verdict", "certainty")})
            mem.update(rec_i)
            inv.append((time.perf_counter() - t0) * 1000)
        out["investigation_overhead_ms_lookup_plus_update"] = summary(inv)

        t0 = time.perf_counter()
        rb = mem.rebuild()
        out["rebuild"] = {"elapsed_s": round(time.perf_counter() - t0, 2), "cases": rb["cases"],
                          "fingerprints": rb["fingerprints"], "entities": rb["entities"]}
        disk = sum(p.stat().st_size for p in ws.home.rglob("*") if p.is_file())
        cases_bytes = [p.stat().st_size for p in (ws.home / "cases").rglob("*.json")]
        out["disk"] = {"total_mb": round(disk / 1e6, 1), "avg_case_file_bytes": round(statistics.mean(cases_bytes)),
                       "recurring_summary_bytes": (ws.home / "recurring-alerts" / "summary.json").stat().st_size,
                       "index_json_bytes": (ws.home / "index.json").stat().st_size}

        repo = HOME.parent.parent
        rule = (repo / ".cursor" / "rules" / "soc-case-memory.mdc")
        skill = (repo / ".cursor" / "skills" / "soc-case-memory" / "SKILL.md")
        session = json.loads(ws.hook(SESSION_HOOK, {}).stdout).get("additional_context", "")
        out["static_context_tokens"] = {
            "always_applied_rule": tokens(rule.read_text()) if rule.exists() else None,
            "skill_frontmatter_description": tokens(skill.read_text().split("---")[1]) if skill.exists() else None,
            "sessionStart_additional_context": tokens(session),
        }
        out["sample_output"] = sample_text
        print(json.dumps(out, indent=1))
        if args.out:
            Path(args.out).write_text(json.dumps(out, indent=1))
    finally:
        ws.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())

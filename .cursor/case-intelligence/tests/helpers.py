"""Test helpers: isolated workspaces and subprocess runners for the real entrypoints."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

HOME = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HOME))

from caseintel.config import load_config  # noqa: E402
from caseintel.memory import Memory  # noqa: E402

CLI = HOME / "case_memory.py"
MCP = HOME / "mcp_server.py"
STOP_HOOK = HOME / "hooks" / "stop.py"
SESSION_HOOK = HOME / "hooks" / "session_start.py"

BASE_RECORD: dict[str, Any] = {
    "case_id": "1001",
    "source_system": "google-secops",
    "investigation_status": "completed",
    "investigation_date": "2026-11-01T10:00:00Z",
    "detection": {"name": "Suspicious PowerShell Download Cradle", "source": "CrowdStrike Falcon"},
    "devices": [{"hostname": "WS01.corp.local"}],
    "users": ["CORP\\jdoe"],
    "files": [{"path": "C:\\Users\\jdoe\\AppData\\Local\\Temp\\upd.ps1",
               "sha256": "a" * 64}],
    "processes": [{
        "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "command_line": "powershell -nop -w hidden -File C:\\Users\\jdoe\\AppData\\Local\\Temp\\upd.ps1",
        "parent_path": "C:\\Program Files\\Corp\\agent.exe",
    }],
    "network": {"domains": ["updates.corp-it.example"]},
    "mitre": ["T1059.001"],
    "verdict": "benign",
    "certainty": "confirmed",
    "confidence": "high",
    "evidence_supporting": ["Script signed by corporate code-signing certificate"],
    "evidence_contradicting": ["Hidden window flag is unusual"],
    "analyst_conclusion": "Corporate IT updater; expected behavior.",
}


def record(**overrides: Any) -> dict:
    rec = copy.deepcopy(BASE_RECORD)
    for key, value in overrides.items():
        if value is None:
            rec.pop(key, None)
        else:
            rec[key] = value
    return rec


class Workspace:
    """A throwaway workspace with its own .cursor/case-intelligence home and config."""

    def __init__(self, fsync: bool = False, **config: Any) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="casemem-ws-"))
        self.home = self.root / ".cursor" / "case-intelligence"
        self.home.mkdir(parents=True)
        cfg = json.loads((HOME / "memory-config.json").read_text())
        cfg["write"]["fsync"] = fsync
        for key, value in config.items():
            if isinstance(value, dict) and isinstance(cfg.get(key), dict):
                cfg[key].update(value)
            else:
                cfg[key] = value
        self.write_config(cfg)
        self.env = dict(os.environ, CASE_INTEL_HOME=str(self.home), CASE_INTEL_WORKSPACE=str(self.root))
        self.env.pop("CASE_INTEL_DATA_DIR", None)

    def write_config(self, cfg: dict) -> None:
        (self.home / "memory-config.json").write_text(json.dumps(cfg, indent=2))

    def memory(self) -> Memory:
        saved = {k: os.environ.get(k) for k in ("CASE_INTEL_HOME", "CASE_INTEL_WORKSPACE")}
        os.environ["CASE_INTEL_HOME"] = str(self.home)
        os.environ["CASE_INTEL_WORKSPACE"] = str(self.root)
        try:
            return Memory(load_config(self.home))
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def write_json(self, name: str, obj: Any) -> Path:
        path = self.root / name
        path.write_text(json.dumps(obj))
        return path

    def cli(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(CLI), *args], env=self.env, input=stdin,
                              capture_output=True, text=True, cwd=str(self.root), timeout=120)

    def cli_json(self, *args: str) -> dict:
        proc = self.cli("--json", *args)
        assert proc.stdout.strip(), proc.stderr
        return json.loads(proc.stdout)

    def hook(self, script: Path, payload: dict) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(script)], env=self.env, input=json.dumps(payload),
                              capture_output=True, text=True, cwd=str(self.root), timeout=120)

    def cleanup(self) -> None:
        for path in self.root.rglob("*"):
            try:
                path.chmod(0o700)
            except OSError:
                pass
        shutil.rmtree(self.root, ignore_errors=True)


class MCPClient:
    def __init__(self, ws: Workspace) -> None:
        self.proc = subprocess.Popen([sys.executable, str(MCP)], env=ws.env, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=str(ws.root))
        self._id = 0

    def request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        assert self.proc.stdin and self.proc.stdout
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        return json.loads(self.proc.stdout.readline())

    def notify(self, method: str) -> None:
        assert self.proc.stdin
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.proc.stdin.flush()

    def call(self, name: str, arguments: dict) -> dict:
        return self.request("tools/call", {"name": name, "arguments": arguments})["result"]

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        self.proc.wait(timeout=10)
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream:
                stream.close()


class WorkspaceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.ws = Workspace()
        self.addCleanup(self.ws.cleanup)
        self.mem = self.ws.memory()

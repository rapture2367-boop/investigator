"""Configuration and path resolution."""

from __future__ import annotations

import copy
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HOME_ENV = "CASE_INTEL_HOME"
DATA_ENV = "CASE_INTEL_DATA_DIR"
WORKSPACE_ENV = "CASE_INTEL_WORKSPACE"
CONFIG_NAME = "memory-config.json"

DEFAULTS: dict[str, Any] = {
    "schema_version": 1,
    "enabled": True,
    "data_dir": ".",
    "allow_data_dir_outside_workspace": False,
    "retention_days": 730,
    "lookup": {
        "max_results": 5,
        "max_entity_lookups": 24,
        "time_budget_ms": 1500,
        "max_diff_reads": 5,
        "recent_postings": 50,
    },
    "recurrence": {"min_occurrences": 2, "summary_max_entries": 5000},
    "write": {"lock_timeout_s": 5.0, "keep_backups": 10, "fsync": True},
    "limits": {
        "max_evidence_items": 15,
        "max_text_chars": 600,
        "max_conclusion_chars": 2000,
        "max_list_items": 50,
        "max_command_line_chars": 2000,
    },
    "privacy": {"user_identity": "hash", "redact_secrets": True},
}


class ConfigError(Exception):
    pass


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def default_home() -> Path:
    env = os.environ.get(HOME_ENV)
    if env:
        return Path(env).expanduser().resolve()
    return Path(__file__).resolve().parent.parent


def workspace_root(home: Path) -> Path:
    env = os.environ.get(WORKSPACE_ENV) or os.environ.get("CURSOR_PROJECT_DIR")
    if env:
        return Path(env).expanduser().resolve()
    if home.parent.name == ".cursor":
        return home.parent.parent
    return home


@dataclass
class Config:
    home: Path
    workspace: Path
    data_dir: Path
    values: dict[str, Any]

    def get(self, *keys: str) -> Any:
        node: Any = self.values
        for key in keys:
            node = node[key]
        return node


def load_config(home: Path | None = None) -> Config:
    home = (home or default_home()).resolve()
    values = copy.deepcopy(DEFAULTS)
    path = home / CONFIG_NAME
    if path.exists():
        try:
            with path.open("r", encoding="utf-8") as handle:
                loaded = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError(f"{path} must contain a JSON object")
        loaded.pop("$comment", None)
        values = _merge(values, loaded)

    if values["privacy"]["user_identity"] not in ("hash", "plain", "omit"):
        raise ConfigError("privacy.user_identity must be one of hash, plain, omit")

    workspace = workspace_root(home)
    raw_data = os.environ.get(DATA_ENV) or values.get("data_dir") or "."
    data_dir = Path(raw_data).expanduser()
    if not data_dir.is_absolute():
        data_dir = home / data_dir
    data_dir = data_dir.resolve()
    if not values.get("allow_data_dir_outside_workspace"):
        try:
            data_dir.relative_to(workspace)
        except ValueError as exc:
            raise ConfigError(
                f"data_dir {data_dir} is outside the workspace {workspace}; "
                "set allow_data_dir_outside_workspace to true to permit it"
            ) from exc
    return Config(home=home, workspace=workspace, data_dir=data_dir, values=values)

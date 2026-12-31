#!/usr/bin/env python3
# Copyright (c) 2026 Alexandru Iosif Mocanu (Sonelu). All rights reserved.
"""Shared test helpers for the Athena 20-tool modular verification suite."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
TOOLS_DIR = BASE_DIR / "tools"
_MODULE_CACHE: dict[str, object] = {}


def load_tool(rel_path: str):
    """Dynamically imports a standalone Athena tool script by relative path (cached)."""
    if rel_path in _MODULE_CACHE:
        return _MODULE_CACHE[rel_path]
    script_path = TOOLS_DIR / rel_path
    mod_name = "athena_tool_" + rel_path.replace("/", "_").replace("\\", "_").replace(".py", "")
    spec = importlib.util.spec_from_file_location(mod_name, script_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    _MODULE_CACHE[rel_path] = mod
    return mod


def run_tool_cli(rel_path: str, args: list[str], cwd: str | Path | None = None, timeout: int = 25) -> subprocess.CompletedProcess:
    """Runs a tool script as a subprocess with deterministic UTF-8 pipe decoding (Windows cp1252 safe)."""
    script_path = TOOLS_DIR / rel_path
    env = dict(os.environ, PYTHONIOENCODING="utf-8", NO_COLOR="1")
    return subprocess.run(
        [sys.executable, str(script_path), *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )

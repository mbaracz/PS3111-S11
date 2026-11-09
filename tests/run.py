#!/usr/bin/env python3
"""run.py: run every offline self-test of the repo, each in its own isolated process. No device is touched.

A test is a test_*.py file under recovery/, analysis/ or tests/.
Each runs as python3 -I -B with a timeout and a 6 GiB address-space limit, or the hard limit when that is lower.
S11_PORT is unset, and S11_RIG_PORT names a missing file (the rig port has a default).
S11_OUTPUT and TMPDIR point at a fresh temporary directory.
A full run then type-checks the repo with mypy and mypy.ini, using .venv/bin/python if it has mypy, else this
interpreter; without mypy in either the check is reported as skipped.
Exit: 0 all passed, 1 a test or the type check failed or timed out, or no test matched.

    python3 tests/run.py          # all tests
    python3 tests/run.py ftl rom  # only paths that contain one of the words
"""
from __future__ import annotations

import os
import resource
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MEMORY = 6 << 30
TIMEOUT_S = 900
VENV_PYTHON = os.path.join(ROOT, ".venv", "bin", "python")


def tests() -> Iterator[str]:
    """Yield every test path, walking recovery/, analysis/ and tests/ in that order with sorted names."""
    for top in ("recovery", "analysis", "tests"):
        for dirpath, dirs, files in os.walk(os.path.join(ROOT, top)):
            dirs[:] = sorted(d for d in dirs if not d.startswith((".", "__")))
            for name in sorted(files):
                path = os.path.join(dirpath, name)
                if name.startswith("test_") and name.endswith(".py"):
                    yield path


def limit() -> None:
    hard = resource.getrlimit(resource.RLIMIT_AS)[1]  # a process cannot raise its hard limit, e.g. one set by ulimit -v
    cap = MEMORY if hard == resource.RLIM_INFINITY else min(MEMORY, hard)
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))


def run(path: str) -> tuple[int | None, float, str]:
    """Run one test and return its exit code (None on a timeout), seconds and output tail."""
    env = {k: v for k, v in os.environ.items() if k != "S11_PORT"}
    with tempfile.TemporaryDirectory() as out:
        env.update(S11_OUTPUT=out, TMPDIR=out, S11_RIG_PORT=os.path.join(out, "no-rig"))
        t0 = time.monotonic()
        try:
            p = subprocess.run(
                [sys.executable, "-I", "-B", path],
                env=env,
                cwd=ROOT,
                preexec_fn=limit,
                capture_output=True,
                text=True,
                timeout=TIMEOUT_S,
            )
        except subprocess.TimeoutExpired as e:
            tail = (
                e.stdout.decode(errors="replace")
                if isinstance(e.stdout, bytes)
                else e.stdout or ""
            )
            return None, time.monotonic() - t0, tail[-2000:]
    return p.returncode, time.monotonic() - t0, (p.stdout + p.stderr)[-2000:]


def mypy_python() -> str | None:
    """The repo's .venv interpreter if it can import mypy, else this one if it can, else None."""
    for python in (VENV_PYTHON, sys.executable):
        probe = [python, "-I", "-B", "-c", "import mypy"]
        if os.path.exists(python) and subprocess.run(probe, capture_output=True).returncode == 0:
            return python
    return None


def type_check() -> tuple[int | None, float, str] | None:
    """Run mypy over the repo and return its exit code (None on a timeout), seconds and output tail, or None
    when no interpreter has mypy."""
    python = mypy_python()
    if python is None:
        return None
    t0 = time.monotonic()
    try:
        p = subprocess.run(
            [python, "-I", "-B", "-m", "mypy"],
            cwd=ROOT,
            preexec_fn=limit,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as e:
        tail = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else e.stdout or ""
        return None, time.monotonic() - t0, tail[-2000:]
    return p.returncode, time.monotonic() - t0, (p.stdout + p.stderr)[-2000:]


def main(words: list[str]) -> int:
    picked = [p for p in tests() if not words or any(w in os.path.relpath(p, ROOT) for w in words)]
    failed: list[str] = []
    for path in picked:
        rc, took, tail = run(path)
        rel = os.path.relpath(path, ROOT)
        print(f"{'ok  ' if rc == 0 else 'FAIL'} {took:6.1f}s {rel}", flush=True)
        if rc != 0:
            failed.append(rel)
            print(f"     {'timeout' if rc is None else f'rc={rc}'}, output tail:\n{tail}")
    print(f"{len(picked) - len(failed)} of {len(picked)} passed" + (f", failed: {' '.join(failed)}" if failed else ""))
    if words:
        return 1 if failed or not picked else 0
    checked = type_check()
    if checked is None:
        print("skip types: mypy is not installed here or in .venv")
        return 1 if failed or not picked else 0
    rc, took, tail = checked
    print(f"{'ok  ' if rc == 0 else 'FAIL'} {took:6.1f}s types (mypy)", flush=True)
    if rc != 0:
        print(f"     {'timeout' if rc is None else f'rc={rc}'}, output tail:\n{tail}")
    return 1 if failed or not picked or rc != 0 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

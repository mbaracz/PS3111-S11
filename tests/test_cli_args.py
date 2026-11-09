#!/usr/bin/env python3
"""Each tool in TOOLS refuses a stray argument, such as `selftest`, with its usage text.

The refusal must come before any output directory, drive or rig access.
A tool that takes one path also refuses a second argument.
The tools in BAD_ARGS also refuse the wrong argument counts, flags and numbers listed there.
The scan wrappers run against a python3-rawio stub, so a missing refusal never reaches the drive.
"""
from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
from typing import cast

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = """
recovery/common/rom.py recovery/common/s11fw.py recovery/common/s11vuc.py recovery/rig/rig_corsair.py recovery/rig/cycle.py
recovery/reflash/s11reflash.py recovery/raw-scan/recover.py recovery/raw-scan/build_u24.py recovery/raw-scan/cand3_scan.py
recovery/raw-scan/candidate_scan.py recovery/l2p/burner_l2p_test.py recovery/l2p/capture_ftl_pslc.py recovery/l2p/capture_re.py
recovery/l2p/collect_l2p.py recovery/l2p/ftl_access.py recovery/l2p/ftl_checkpoint_diag.py recovery/l2p/l2p_normal.py
analysis/files/extract_files.py analysis/l2p/l2p_nand_gtd.py analysis/raw-scan/cand3_analyze.py analysis/raw-scan/gate_analyze.py
recovery/raw-scan/ceiling_full.py recovery/raw-scan/ceiling_test.py analysis/raw-scan/prep_gate.py
analysis/raw-scan/cmp_u16_u24.py analysis/raw-scan/full_diff.py analysis/raw-scan/hole_char.py
analysis/l2p/l2p_decode.py
""".split()
PATH_TOOLS = {"recovery/raw-scan/ceiling_full.py", "recovery/raw-scan/ceiling_test.py"}
BAD_ARGS = {
    "recovery/common/s11vuc.py": (
        "identify selftest", "identify 0", "sysinfo 0", "unlock 0", "flashid 0",
        "peek", "peek 1 2 3", "sram 1", "sram 1 2 3", "sram 0 -1", "crc 1 x", "crc 1 2 3",
        "blockmap 0x1", "blockmap -1", "blockmap 1 2",
        "page 0 1", "page 0 1 2 3", "page 0 pslc 1 2", "page -1 0 0", "page 0 0 -1",
        "page 0 1 2 noeccc", "page 0 1 2 pslc pslc",
        "scan-meta 1 2", "scan-meta 0 pslc x",
        "load-burner a b",
    ),
    "recovery/common/rom.py": (
        "identify selftest",
        "read", "read 1 2", "read x", "read -1",
        "readbuf x",
    ),
    "recovery/common/s11fw.py": ("info", "info x y", "unpack", "unpack x"),
    "analysis/raw-scan/hole_char.py": ("1 2",),
}
WRAPPERS = ("recovery/raw-scan/run_cand3.sh", "recovery/raw-scan/run_candidate_scan.sh")


def main() -> None:
    assert PATH_TOOLS | set(BAD_ARGS) <= set(TOOLS)
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "output")
        env = {
            **os.environ,
            "S11_PORT": os.path.join(tmp, "no-port"),
            "S11_RIG_PORT": os.path.join(tmp, "no-rig"),
            "S11_OUTPUT": out,
            "S11_REFERENCE": os.path.join(tmp, "no-reference"),
        }
        for tool in TOOLS:
            path = os.path.join(ROOT, tool)
            first = cast(str, ast.get_docstring(ast.parse(open(path).read()))).splitlines()[0]
            bad = [line.split() for line in BAD_ARGS.get(tool, ())]
            for args in [["selftest"]] + ([[path, "selftest"]] if tool in PATH_TOOLS else []) + bad:
                p = subprocess.run(
                    [sys.executable, "-I", "-B", path, *args],
                    env=env,
                    cwd=tmp,
                    capture_output=True,
                    text=True,
                )
                said = p.stdout + p.stderr
                assert (
                    p.returncode != 0
                    and "Traceback" not in said
                ), (tool, args, p.returncode, said[-300:])
                assert "usage" in said.lower() or first in said, (tool, args, said[-300:])
                assert not os.path.exists(out), f"{tool} created {out} before refusing {args}"
        stub, calls = os.path.join(tmp, "bin"), os.path.join(tmp, "calls")
        os.mkdir(stub)
        with open(os.path.join(stub, "python3-rawio"), "w") as f:
            f.write(f'#!/bin/sh\necho "$@" >> "{calls}"\n')
        os.chmod(os.path.join(stub, "python3-rawio"), 0o755)
        for sh in WRAPPERS:
            path = os.path.join(ROOT, sh)
            assert "\npython3-rawio " in open(path).read(), f"{sh} must call python3-rawio through PATH"
            # no /usr/local/bin in PATH: the real python3-rawio stays out of reach
            p = subprocess.run(
                ["bash", path, "selftest"],
                env={"PATH": stub + ":/usr/bin:/bin"},
                cwd=tmp,
                capture_output=True,
                text=True,
            )
            assert (
                p.returncode == 1
                and "usage" in p.stderr
                and not os.path.exists(calls)
            ), (sh, p.returncode, p.stderr)
    print("selftest OK")


if __name__ == "__main__":
    main()

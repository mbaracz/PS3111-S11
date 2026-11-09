#!/usr/bin/env python3
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rom  # noqa: E402
import sgio  # noqa: E402


def selftest() -> None:
    for bad in (0x92, 0xE8, 0x30, 0x35, 0xCA, 0xEF, 0x00):
        try:
            rom.check(bad)
        except rom.SafetyViolation:
            continue
        raise AssertionError(f"0x{bad:02X} passed the whitelist")
    assert not set(rom.ALLOW) & set(rom.DENY)
    cases = [
        (["identify"], ("identify", None)),
        (["readbuf"], ("readbuf", None)),
        (["read", "0x10"], ("read", 16)),
    ]
    for argv, parsed in cases:
        assert rom.parse_args(argv) == parsed, argv
    with tempfile.TemporaryDirectory() as tmp:  # a held node refuses the command before the journal and the send
        node = os.path.join(tmp, "node")
        open(node, "xb").close()
        with (
            sgio.SgDevice(node),
            mock.patch.object(rom, "target", lambda: (node, "x")),
            mock.patch.object(sgio, "LOCK_WAIT_S", 0),
            mock.patch.dict(os.environ, S11_OUTPUT=tmp),
        ):
            try:
                rom.send_pio_in(0xEC)
            except sgio.SgioError as e:
                assert "busy" in str(e), e
            else:
                raise AssertionError("command sent past a held lock")
        assert os.listdir(tmp) == ["node"], os.listdir(tmp)
        # an exception from execute() leaves a journal line with its class and text, and propagates unchanged
        errors = (sgio.SgioError("host_status=0x03"), TimeoutError("timed out"))
        with (
            mock.patch.object(rom, "target", lambda: (node, "x")),
            mock.patch.dict(os.environ, S11_OUTPUT=tmp),
        ):
            for e in errors:  # type: ignore[misc]
                with mock.patch.object(sgio.SgDevice, "execute", side_effect=e):  # type: ignore[misc]
                    try:
                        rom.send_pio_in(0xEC)
                    except type(e) as got:  # type: ignore[misc]
                        assert got is e, got
                    else:
                        raise AssertionError("execute() error swallowed")
        journal, = (f for f in os.listdir(tmp) if f.startswith("rom-commands-"))
        lines = open(os.path.join(tmp, journal)).read().splitlines()
        assert len(lines) == 4 and all(lines[i].endswith(f" ERROR IDENTIFY DEVICE lba=0 {type(e).__name__}: {e}")
                                       for i, e in ((1, errors[0]), (3, errors[1]))), lines
    # -O strips the asserts, so the module exits at import, before it parses an argument or opens a device
    env = {**os.environ, "S11_PORT": "/nonexistent/s11-port"}
    p = subprocess.run([sys.executable, "-O", "-I", "-B", rom.__file__, "selftest"], env=env,
                       capture_output=True, text=True)
    refusal = "rom.py: the safety checks are asserts and -O removes them, run without -O\n"
    assert (p.returncode, p.stderr) == (1, refusal), (p.returncode, p.stdout, p.stderr)
    print("selftest OK")


if __name__ == "__main__":
    selftest()

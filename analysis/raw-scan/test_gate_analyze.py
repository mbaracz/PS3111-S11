#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
from typing import cast

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import gate_analyze as ga  # noqa: E402


def selftest() -> None:
    with tempfile.TemporaryDirectory() as d:
        ga.CAND = os.path.join(d, "c")
        with open(ga.CAND, "wb") as f:
            f.write(ga.CREC.pack(8, 7, 0, b"a" * 16))  # fi 1, a candidate
            f.write(ga.CREC.pack(8, ga.SUMMARY_SEQ, 0, b"b" * 16))  # fi 1, higher seq than the candidate
            f.write(ga.CREC.pack(16, ga.SUMMARY_SEQ, 0, b"c" * 16))  # fi 2, summary only: no candidates
            f.write(ga.CREC.pack(24, 9, 0, b"d" * 16))  # fi 3, a passing frame
            f.write(ga.CREC.pack(0, 5, 0, ga.H0))  # fi 0, an empty slot
            f.write(ga.CREC.pack(0, 4, 0, b"e" * 16))  # fi 0, a real copy with a lower seq stays
            f.write(ga.CREC.pack(32, 6, 0, ga.H0))  # fi 4, a zero frame off LBA 0 stays
        fail = {0: (2, b""), 1: (3, b""), 2: (3, b""), 4: (2, b"")}
        exp = {0: [(4, b"e" * 16)], 1: [(7, b"a" * 16)], 4: [(6, ga.H0)]}
        assert ga.read_candidates(fail) == (exp, 7, 2), "summary records or empty slots were counted as candidates"
        ga.REFH = os.path.join(d, "h")
        ga.REFH_ID = os.path.join(d, "h.id")
        ga.FAIL_ID = os.path.join(d, "f.id")
        for path in (ga.REFH, ga.REFH_ID, ga.FAIL_ID):
            assert path + " is missing" in cast(str, ga.ceiling_blocker()), path
            open(path, "w").write("a ref 16384 2\n")  # a path with a space, 4 frames
        open(ga.REFH, "wb").write(bytes(16 * 4))
        assert ga.ceiling_blocker() is None, "the same reference was refused"
        open(ga.REFH, "wb").write(bytes(16))
        assert "run cand3_analyze.py" in cast(str, ga.ceiling_blocker()), "a cut ref-hash.bin was accepted"
        open(ga.REFH, "wb").write(bytes(16 * 4))
        open(ga.FAIL_ID, "w").write("a ref 16384 3\n")
        assert "different references" in cast(str, ga.ceiling_blocker()), "another reference was accepted"
        # prep_gate.py writes the id last. Without it main() exits before reading failing-frames.bin, still missing here
        ga.FAIL = os.path.join(d, "f")
        os.remove(ga.FAIL_ID)
        refused = io.StringIO()
        try:
            with contextlib.redirect_stdout(refused):
                ga.main()
        except SystemExit as e:
            assert "f.id is missing" in str(e) and not refused.getvalue(), (e, refused.getvalue())
        else:
            raise AssertionError("main() went on without the failing-frames.bin id")
        open(ga.FAIL, "wb").write(ga.FREC.pack(1, 3, b"a" * 16))  # fi 1, whose candidate equals the reference
        open(ga.FAIL_ID, "w").write("a ref 16384 2\n")
        counted = io.StringIO()
        with contextlib.redirect_stdout(counted):
            ga.main()
        assert "failing frames: 1" in counted.getvalue(), counted.getvalue()
    print("selftest OK")


if __name__ == "__main__":
    selftest()

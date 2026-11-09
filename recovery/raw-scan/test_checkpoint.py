#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Callable
from typing import TYPE_CHECKING
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checkpoint  # noqa: E402

if TYPE_CHECKING:
    import array


def selftest() -> None:
    real_replace = os.replace
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "x.img")
        bestf = os.path.join(tmp, "x.bin")
        state = os.path.join(tmp, "x.json")
        paths = (out, bestf, state)

        def start(nframes: int = 4) -> tuple[array.array[int], set[tuple[int, int]]]:
            return checkpoint.load(out, bestf, state, "I", nframes, 4096)[:2]

        best, done = start()
        assert best.tolist() == [0] * 4 and done == set() and os.path.getsize(out) == 4096
        assert start() == (best, done)

        best[2] = 0xABCDEF
        done.add((1, 7))
        calls: list[str] = []

        def replace(a: str, b: str) -> None:
            calls.append(os.path.basename(b))
            real_replace(a, b)

        with (
            open(out, "r+b") as f,
            mock.patch.object(os, "fsync", lambda fd: calls.append("fsync")),
            mock.patch.object(os, "replace", replace),
        ):
            checkpoint.save(f, bestf, state, best, done)
        assert calls == ["fsync", "fsync", "x.bin", "fsync", "x.json"], calls
        assert start() == (best, done)

        with open(out, "r+b") as f:
            checkpoint.save(f, bestf, state, best, done, lost=3)
        assert checkpoint.load(out, bestf, state, "I", 4, 4096)[2] == 3

        for before, after in ((0o664, 0o600), (0o444, 0o400)):
            os.chmod(out, before)
            start()
            assert os.stat(out).st_mode & 0o777 == after, oct(before)

        with mock.patch.object(os, "fsync", side_effect=OSError):
            try:
                checkpoint.write_atomic(bestf, b"cut")
            except OSError:
                pass
            else:
                raise AssertionError("a failed fsync was swallowed")
        assert start() == (best, done)

        for gone in paths:
            os.rename(gone, gone + ".away")
            try:
                start()
            except SystemExit as e:
                assert gone in str(e), e
            else:
                raise AssertionError(f"started without {gone}")
            os.rename(gone + ".away", gone)
        try:
            start(5)
        except SystemExit as e:
            assert bestf in str(e), e
        else:
            raise AssertionError("a table of another size was accepted")

        # a cut image or an unreadable state stops the resume before any scan
        os.chmod(out, 0o600)  # the read-only case above left the image 0400
        good = open(state, "rb").read()
        cuts: list[tuple[str, Callable[[], object]]] = [
            (out, lambda: os.truncate(out, 4095)),
            (state, lambda: open(state, "w").write("{")),
            (state, lambda: open(state, "w").write("[]")),
            (state, lambda: open(state, "w").write("{}")),
        ]
        for what, cut in cuts:
            cut()
            try:
                start()
            except SystemExit as e:
                assert what in str(e), e
            else:
                raise AssertionError(f"resumed from a broken {what}")
            os.truncate(out, 4096)
            open(state, "wb").write(good)
        assert start() == (best, done)
    print("selftest OK")


if __name__ == "__main__":
    selftest()

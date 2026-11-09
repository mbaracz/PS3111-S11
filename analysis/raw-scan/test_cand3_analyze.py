#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, NamedTuple, NoReturn
from unittest import mock

import numpy as np

if TYPE_CHECKING:
    from typing_extensions import Buffer

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import cand3_analyze as ca  # noqa: E402

FRAME = 4096  # the test's own frame size, so a wrong ca.FR shows


class Candidate(NamedTuple):
    lba: int
    seq: int
    mode: int
    ce: int
    blk: int
    pg: int
    fr: int
    h: bytes


def frame(fill: int) -> bytes:
    return bytes([fill]) * FRAME


def digest(data: bytes) -> bytes:
    return hashlib.blake2b(data, digest_size=16).digest()


def selftest() -> None:
    H: Callable[[int], bytes] = lambda x: hashlib.blake2b(
        x.to_bytes(4, "little"),
        digest_size=16,
    ).digest()
    refh = np.array(
        [np.void(H(4)), np.void(H(1)), np.void(H(2)), np.void(H(3)), np.void(ca.H0)],
        dtype="V16",
    )
    rows = [
        # fi0: lower seq, hit
        Candidate(lba=0, seq=3, mode=0x80, ce=0, blk=40, pg=0, fr=2, h=H(4)),
        # fi0: empty slot with a higher seq -> dropped
        Candidate(lba=0, seq=9, mode=0x80, ce=1, blk=40, pg=0, fr=3, h=ca.H0),
        # fi1: older page
        Candidate(lba=8, seq=5, mode=0x80, ce=0, blk=10, pg=3, fr=0, h=H(99)),
        # fi1: higher page, same seq -> tuple hits
        Candidate(lba=8, seq=5, mode=0x80, ce=1, blk=10, pg=7, fr=0, h=H(1)),
        # fi1: later in the scan (CE2), lower page -> u16/u24 miss
        Candidate(lba=8, seq=5, mode=0x80, ce=2, blk=10, pg=1, fr=0, h=H(98)),
        # fi2: higher seq, hit
        Candidate(lba=16, seq=9, mode=0x03, ce=0, blk=20, pg=0, fr=0, h=H(2)),
        # fi2: lower seq
        Candidate(lba=16, seq=4, mode=0x80, ce=2, blk=30, pg=9, fr=0, h=H(97)),
    ]  # fi3: no candidates -> hole
    r = np.array(rows, dtype=ca.REC)
    w = ca.measure(r, refh)
    exp = {"data_frames": 4, "ceiling": 3, "holes": 1,
           "u16": 2, "u24": 2, "tuple+": 3, "tuple-": 3, "tupleT": 3}
    assert w == exp, w
    selftest_key_layout()
    selftest_ref_cache()
    selftest_main()
    selftest_progress()
    print("selftest OK", w)


def selftest_key_layout() -> None:
    """Each field fills its own hex digits of a key, so a moved or resized field changes the key."""
    record = Candidate(lba=0, seq=0xABCD, mode=0x5E, ce=0x7, blk=0x9AB, pg=0x1234, fr=0x2, h=bytes(16))
    keys = {
        name: int(k[0])
        for name, k in ca.arbiter_keys(np.array([record], dtype=ca.REC)).items()
    }
    # digit groups: seq, mode, page, CE, a zero nibble, block, frame
    expected = {
        "u16": 0xABCD,
        "u24": 0xABCD_5E,
        "tuple+": 0xABCD_1234_7_0_9AB_2,
        "tuple-": 0xABCD_1234_8_0_654_1,  # 15 - CE, 4095 - block, 3 - frame
        "tupleT": 0xABCD_5E_1234_7_0_9AB_2,
    }
    assert keys == expected, {name: hex(k) for name, k in keys.items()}


def selftest_ref_cache() -> None:
    real_replace = os.replace
    real_open = open

    def stop_after_swap(a: str, b: str) -> NoReturn:
        real_replace(a, b)
        raise KeyboardInterrupt

    def stop_before_swap(a: str, b: str) -> NoReturn:
        raise KeyboardInterrupt

    class FullDisk(io.FileIO):
        def write(self, b: Buffer) -> NoReturn:
            raise OSError(errno.ENOSPC, "no space left on device")

    def open_full_disk(path: str, *args: Any) -> Any:
        if path == ca.REFH + ".tmp":
            return io.BufferedWriter(FullDisk(path, "w"))
        return real_open(path, *args)

    with tempfile.TemporaryDirectory() as d:
        ca.REF = os.path.join(d, "ref")
        ca.REFH = os.path.join(d, "re", "h")  # a directory the first run creates
        ca.REFH_ID = os.path.join(d, "re", "h.id")
        open(ca.REF, "wb").write(bytes(ca.FR))
        first = ca.ref_hashes()
        assert np.array_equal(first, ca.ref_hashes()), "cached hashes changed"
        open(ca.REF, "wb").write(b"\1" * 2 * ca.FR)
        two_frames = ca.ref_hashes()
        assert len(two_frames) == 2, "hashes of the old reference were reused"
        planted = b"\xee" * 32
        open(ca.REFH, "wb").write(planted)
        assert ca.ref_hashes().tobytes() == planted, "a cache hit read the reference again"
        # a run on another reference of the same size stops right after the swap. Then the first reference returns
        old, ca.REF = ca.REF, os.path.join(d, "ref2")
        open(ca.REF, "wb").write(b"\2" * 2 * ca.FR)
        try:
            with mock.patch.object(os, "replace", stop_after_swap):
                ca.ref_hashes()
        except KeyboardInterrupt:
            ca.REF = old
        else:
            raise AssertionError("the run was not stopped")
        assert np.array_equal(ca.ref_hashes(), two_frames), "the old id vouched for hashes of another reference"
        # the write fails on flush. The next run has room again
        kept = open(ca.REFH, "rb").read(), open(ca.REFH_ID).read()
        ca.REF = os.path.join(d, "ref3")
        open(ca.REF, "wb").write(b"\3" * 4 * ca.FR)
        try:
            with mock.patch("builtins.open", open_full_disk):
                ca.ref_hashes()
        except OSError:
            pass
        else:
            raise AssertionError("the run went on after a failed write")
        assert (open(ca.REFH, "rb").read(), open(ca.REFH_ID).read()) == kept, "a failed write changed the cache"
        assert len(ca.ref_hashes()) == 4, "the run after a failed write did not rebuild the hashes"
        # a crash left the id beside a cut hash file. The rebuild must fsync before the swap
        whole = open(ca.REFH, "rb").read()
        with open(ca.REFH, "r+b") as f:
            f.truncate(16)
        synced = []

        def fsync(fd: int) -> None:
            st = os.fstat(fd)
            synced.append((st.st_ino, st.st_size))  # bytes left in the write buffer show as a smaller size

        def replace_synced(a: str, b: str) -> None:
            st = os.stat(a)
            assert synced[-1:] == [(st.st_ino, st.st_size)], "the hashes were swapped in unsynced"
            real_replace(a, b)

        with (
            mock.patch.object(os, "fsync", fsync),
            mock.patch.object(os, "replace", replace_synced),
        ):
            assert ca.ref_hashes().tobytes() == whole, "the id vouched for a cut hash file"
        assert open(ca.REFH, "rb").read() == whole, "the cut hash file was not rebuilt"
        # the id carries the mtime: the same path and size with new bytes and a newer mtime must rehash
        ca.REF = os.path.join(d, "ref_mtime")
        ca.REFH = os.path.join(d, "re", "hm")
        ca.REFH_ID = ca.REFH + ".id"
        open(ca.REF, "wb").write(b"\5" * 2 * ca.FR)
        os.utime(ca.REF, ns=(10**18, 10**18))
        ca.ref_hashes()
        open(ca.REF, "wb").write(b"\6" * 2 * ca.FR)  # same size, other content
        os.utime(ca.REF, ns=(2 * 10**18, 2 * 10**18))  # a newer mtime
        rehashed = ca.ref_hashes().tobytes()
        assert rehashed == digest(b"\6" * ca.FR) * 2, "a same-size reference with a newer mtime was not rehashed"
        # a stop just before the swap must not leave an id that vouches for the old hashes
        ca.REF = os.path.join(d, "ref_before1")
        ca.REFH = os.path.join(d, "re", "hb")
        ca.REFH_ID = ca.REFH + ".id"
        open(ca.REF, "wb").write(b"\7" * 2 * ca.FR)
        ca.ref_hashes()
        ca.REF = os.path.join(d, "ref_before2")
        open(ca.REF, "wb").write(b"\x08" * 2 * ca.FR)  # same size as ref_before1, other content
        try:
            with mock.patch.object(os, "replace", stop_before_swap):
                ca.ref_hashes()
        except KeyboardInterrupt:
            pass
        else:
            raise AssertionError("the run was not stopped")
        assert ca.ref_hashes().tobytes() == digest(b"\x08" * ca.FR) * 2, "a stop before the swap left a misleading id"


def selftest_main() -> None:
    """Run the script on a small image as a user would, with every arbiter key scoring a different count."""
    zero = bytes(FRAME)
    fills = [10, 11, 12, 13, 14, 15, 16, None, None, 19, 20, 21]  # None marks a zero reference frame
    ref_frames = [zero if fill is None else frame(fill) for fill in fills]
    image = b"".join(ref_frames) + b"\7" * 50  # a cut frame at the end is ignored
    expected_cache = b"".join(digest(fr) for fr in ref_frames)
    rows = [
        # fi0: a hit for every key, plus a dropped empty slot (lba 0, zero frame, higher seq)
        Candidate(lba=0, seq=50, mode=4, ce=0, blk=0, pg=0, fr=0, h=digest(frame(10))),
        Candidate(lba=0, seq=99, mode=4, ce=0, blk=0, pg=0, fr=0, h=ca.H0),
        # fi2: higher mode and page -> u24, tuple+, tuple-, tupleT hit, u16 miss
        Candidate(lba=16, seq=50, mode=9, ce=0, blk=0, pg=5, fr=0, h=digest(frame(12))),
        Candidate(lba=16, seq=50, mode=4, ce=0, blk=0, pg=2, fr=0, h=digest(frame(112))),
        # fi3: equal mode and page, higher CE -> tuple+, tupleT hit. u16, u24, tuple- miss
        Candidate(lba=24, seq=50, mode=4, ce=7, blk=0, pg=3, fr=0, h=digest(frame(13))),
        Candidate(lba=24, seq=50, mode=4, ce=2, blk=0, pg=3, fr=0, h=digest(frame(113))),
        # fi4: lower mode but higher page -> tuple+, tuple- hit. u16, u24, tupleT miss
        Candidate(lba=32, seq=50, mode=4, ce=0, blk=0, pg=8, fr=0, h=digest(frame(14))),
        Candidate(lba=32, seq=50, mode=9, ce=0, blk=0, pg=2, fr=0, h=digest(frame(114))),
        # fi5: higher mode and CE on the miss -> only tuple- hits
        Candidate(lba=40, seq=50, mode=4, ce=2, blk=0, pg=1, fr=0, h=digest(frame(15))),
        Candidate(lba=40, seq=50, mode=9, ce=7, blk=0, pg=1, fr=0, h=digest(frame(115))),
        # fi6: equal mode and page, higher CE on the miss -> only tuple- hits
        Candidate(lba=48, seq=50, mode=4, ce=2, blk=0, pg=1, fr=0, h=digest(frame(16))),
        Candidate(lba=48, seq=50, mode=4, ce=7, blk=0, pg=1, fr=0, h=digest(frame(116))),
        # fi8: a candidate matching a zero reference frame, off LBA 0 so it is not the empty slot
        Candidate(lba=64, seq=50, mode=4, ce=0, blk=0, pg=0, fr=0, h=ca.H0),
        # fi9: a seen data frame whose only candidate misses -> not a ceiling frame
        Candidate(lba=72, seq=50, mode=4, ce=0, blk=0, pg=0, fr=0, h=digest(frame(119))),
        # fi10, fi11: hits for every key. fi11 is the last reference frame
        Candidate(lba=80, seq=50, mode=4, ce=0, blk=0, pg=0, fr=0, h=digest(frame(20))),
        Candidate(lba=88, seq=50, mode=4, ce=0, blk=0, pg=0, fr=0, h=digest(frame(21))),
        # fi12: the first frame past the end of the reference -> dropped
        Candidate(lba=96, seq=50, mode=4, ce=0, blk=0, pg=0, fr=0, h=digest(frame(122))),
    ]  # fi1 is a data hole, fi7 a zero frame with no candidate
    expected_stdout = (
        "candidates: 17\n"
        "  reference: 0 GiB\r\n"
        "reference data frames: 10\n"
        "  ceiling           8   80.000 %\n"
        "  u16               3   30.000 %\n"
        "  u24               4   40.000 %\n"
        "  tuple+            6   60.000 %\n"
        "  tuple-            7   70.000 %\n"
        "  tupleT            5   50.000 %\n"
        "  holes             1   10.000 %\n"
        "  tuple+ - u24: +2 frames, tuple- - u24: +3\n"
        "  candidate set of cand3_scan.py: u16 and u24 can differ from the recover.py and build_u24.py images,"
        " see its docstring\n"
    )
    with tempfile.TemporaryDirectory() as d:
        ref = os.path.join(d, "ref.img")
        out = os.path.join(d, "out")
        open(ref, "wb").write(image)
        link = os.path.join(d, "link.img")
        os.symlink(ref, link)
        os.makedirs(os.path.join(out, "re"))
        np.array(rows, dtype=ca.REC).tofile(os.path.join(out, "re", "cand3-scan.bin"))
        env = dict(os.environ, S11_OUTPUT=out, S11_REFERENCE=link)
        script = [sys.executable, "-I", "-B", ca.__file__]
        # bytes: text mode would turn the progress line's \r into \n
        usage = subprocess.run(script + ["selftest"], env=env, cwd=d, capture_output=True)
        assert (
            usage.returncode,
            usage.stdout,
            usage.stderr.decode(),
        ) == (1, b"", ca.__doc__ + "\n"), usage
        run = subprocess.run(script, env=env, cwd=d, capture_output=True)
        assert (
            run.returncode,
            run.stderr,
            run.stdout.decode(),
        ) == (0, b"", expected_stdout), run
        cache = open(os.path.join(out, "re", "ref-hash.bin"), "rb").read()
        assert cache == expected_cache, "ref-hash.bin does not hold one hash per whole frame of the reference"
        path, size, _ = open(os.path.join(out, "re", "ref-hash.bin.id")).read().rsplit(" ", 2)
        # gate_analyze.py compares this path with prep_gate.py's id and reads the size back from it
        assert (path, int(size)) == (os.path.realpath(ref), len(image)), (path, size)


def selftest_progress() -> None:
    """1 GiB and one frame: 16 reads of 64 MiB and a short one, each followed by a flushed progress line in GiB."""
    with tempfile.TemporaryDirectory() as d:
        ca.REF = os.path.join(d, "ref")
        ca.REFH = os.path.join(d, "h")
        ca.REFH_ID = os.path.join(d, "h.id")
        with open(ca.REF, "wb") as f:
            f.truncate((1 << 30) + FRAME)  # sparse: no disk space used
        screen = io.StringIO()
        with contextlib.redirect_stdout(screen), mock.patch.object(screen, "flush") as flush:
            ca.ref_hashes()
    assert (
        screen.getvalue()
        == "  reference: 0 GiB\r" * 15 + "  reference: 1 GiB\r" * 2 + "\n"
    ), screen.getvalue()
    assert flush.call_count == 17, "a progress line waited in the buffer"


if __name__ == "__main__":
    selftest()

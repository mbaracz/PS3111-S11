#!/usr/bin/env python3
"""Offline tests of the raw-scan scanners against a fake s11vuc.

Covers: stop signals, resume after a kill, a lost drive or a crash, u16 and u24 ties, 0x78 page 0, non-burner refusal,
periodic checkpoints, journal sync and close, frame 0, summary pages, empty slots, owner-only outputs,
lost and unread pages, replies without registers, failed state writes, fsync before rename.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import logging
import os
import pickle
import re
import runpy
import signal
import struct
import subprocess
import sys
import tempfile
import types
from collections.abc import Container, Iterable
from typing import TYPE_CHECKING, Any, NamedTuple, Self
from unittest import mock

if TYPE_CHECKING:
    import s11vuc

HERE = os.path.dirname(os.path.abspath(__file__))
CE = 2
BLOCKS = 320
PAGES = 2
LAST = CE * BLOCKS - 1
FRAMES = 64
FTL_HEADER = bytes.fromhex("e8ffff1f")
LOGGED = io.StringIO()
SERIES = {(n, pg) for n in range(30, CE * BLOCKS) for pg in range(PAGES)}  # every page from block 30 on fails


class Scanner(NamedTuple):
    name: str
    result: str
    state: str
    full_pass_rc: int | None


SCANNERS = (
    Scanner(name="recover", result="recover-logical.img", state="recover-state.json", full_pass_rc=None),
    Scanner(name="build_u24", result="recover-u24.img", state="u24-state.json", full_pass_rc=None),
    Scanner(name="candidate_scan", result="re/cand-scan.bin", state="re/cand-scan-state.json", full_pass_rc=0),
    Scanner(name="cand3_scan", result="re/cand3-scan.bin", state="re/cand3-scan-state.json", full_pass_rc=0),
    Scanner(name="ceiling_full", result="ceiling-full-ckpt.pkl", state="ceiling-full-ckpt.pkl", full_pass_rc=None),
)


class VucError(Exception):
    pass


class VucNoRegisters(VucError):
    pass


class SgioError(Exception):
    """Stands in for sgio.SgioError. Neither is an OSError."""


def frame(fi: int) -> bytes:
    return bytes([fi | 0x80]) * 4096  # the high bit keeps frame 0 nonempty. The ceiling reports skip empty reference frames


class Burner:
    """Fake burner drive: even blocks match the reference, odd blocks are stale, later blocks have a higher seq.

    (block, page) pairs in fail raise VucError. Pairs in noregs raise VucNoRegisters, a hang's reply.
    scatter shifts sectors in frames.
    trace records reads, journal syncs and closes in order.
    """

    def __init__(
        self,
        skip: Container[int] = (),
        term_at: int | None = None,
        kill_at: int | None = None,
        hang_at: int | None = None,
        scatter: bool = False,
        trace: list[str] | None = None,
        fail: Container[tuple[int, int]] = (),
        noregs: Container[tuple[int, int]] = (),
        old: Container[int] = (),
        fill78: Container[int] = (),
        term_sig: signal.Signals = signal.SIGTERM,
        hang_exc: type[Exception] = OSError,
        bug_at: int | None = None,
        fail_once: Iterable[tuple[int, int]] = (),
        header: bytes = FTL_HEADER,
    ) -> None:
        self.skip = skip
        self.term_at = term_at
        self.kill_at = kill_at
        self.hang_at = hang_at
        self.scatter = scatter
        self.fail = fail
        self.noregs = noregs
        self.old = old
        self.fill78 = fill78
        self.term_sig = term_sig
        self.hang_exc = hang_exc
        self.bug_at = bug_at
        self.fail_once = set(fail_once)
        self.header = header
        self.trace = [] if trace is None else trace

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.trace.append("close")

    def identify(self) -> bytes:
        return b""

    def sysinfo(self) -> s11vuc.SysInfo:
        return {  # type: ignore[typeddict-item]
            "ce_count": CE,
            "blocks_per_die": BLOCKS,
            "pages_per_block": PAGES,
            "vuc_mode": 3,
        }

    def journal_sync(self) -> None:
        self.trace.append("sync")

    def read_page(self, si: s11vuc.SysInfo, ce: int, block: int, page: int) -> tuple[bytes, bytes]:
        n = ce * BLOCKS + block
        self.trace.append("try")
        if n == self.term_at:
            signal.raise_signal(self.term_sig)
        if n == self.kill_at:
            raise KeyboardInterrupt  # a hard kill: no scanner catches it
        if n == self.bug_at:
            raise AssertionError("a bug, not a hang")
        if n == self.hang_at:
            self.trace.append("hang")
            raise self.hang_exc("transport hang")
        if (n, page) in self.fail:
            raise VucError("ATA error")
        if (n, page) in self.fail_once:
            self.fail_once.discard((n, page))
            raise VucError("ATA error on the first read only")
        if (n, page) in self.noregs:
            self.trace.append("hang")
            raise VucNoRegisters("sense=70000b000000000a00000000000000000000")
        self.trace.append("read")
        meta = bytearray(512)
        if n in self.skip:
            meta[:4] = self.header
        struct.pack_into("<H", meta, 5, 1 if n in self.old else n + 1)  # a block in old holds stale copies
        data: bytes | bytearray = bytearray()
        for fr in range(4):
            fi = 1 + ((n * PAGES + page) * 4 + fr) % (FRAMES - 1)
            struct.pack_into("<I", meta, 0x10 + 0x10 * fr, fi * 8 + (n % 8 if self.scatter else 0))
            data += frame(0xFF if n % 2 else fi)
        if n in self.fill78 and page == 0:
            data = b"\x78" * len(data)  # the fill of a failed decode
        return bytes(data), bytes(meta)


class Origin(Burner):
    """Fake drive with frames 0 to 3 on its first page, and erased pages with seq 0 and LBA fields 0 everywhere else."""

    def read_page(self, si: s11vuc.SysInfo, ce: int, block: int, page: int) -> tuple[bytes, bytes]:
        meta = bytearray(512)
        if (ce, block, page) != (0, 0, 0):
            return bytes(4 * 4096), bytes(meta)
        struct.pack_into("<H", meta, 5, 1)
        for fr in range(4):
            struct.pack_into("<I", meta, 0x10 + 0x10 * fr, fr * 8)
        return b"".join(map(frame, range(4))), bytes(meta)


class Summary(Origin):
    """Fake drive adding two pages with seq 0x1122. Block 7 has a summary page naming frames 0-3, block 14 a data page with frames 4-7."""

    def read_page(self, si: s11vuc.SysInfo, ce: int, block: int, page: int) -> tuple[bytes, bytes]:
        if (ce, page) != (0, 0) or block not in (7, 14):
            return super().read_page(si, ce, block, page)
        summary = block == 7
        meta = bytearray(512)
        meta[4:7] = b"\x33\x22\x11" if summary else b"\x80\x22\x11"
        for fr in range(4):
            struct.pack_into("<I", meta, 0x10 + 0x10 * fr, (fr if summary else 4 + fr) * 8)
        return b"".join(frame(0x55 if summary else 4 + fr) for fr in range(4)), bytes(meta)


class Ties(Origin):
    """Fake drive adding two copies of frame 4 with seq 9: block 7 with meta[4] 5, then block 14 with meta[4] 1.

    Block 21 holds an erased page, seq 0, naming frame 5. Its meta[4] 7 still gives a nonzero u24 key.
    """

    def read_page(self, si: s11vuc.SysInfo, ce: int, block: int, page: int) -> tuple[bytes, bytes]:
        if (ce, page) != (0, 0) or block not in (7, 14, 21):
            return super().read_page(si, ce, block, page)
        meta = bytearray(512)
        meta[4] = {7: 5, 14: 1, 21: 7}[block]
        struct.pack_into("<H", meta, 5, 0 if block == 21 else 9)
        struct.pack_into("<I", meta, 0x10, (5 if block == 21 else 4) * 8)
        return frame(block) + bytes(3 * 4096), bytes(meta)  # slots 1-3 are empty: LBA 0 and a zero frame


class PartlyFilled(Origin):
    """Fake drive adding a newer partly filled page on block 7: frame 4, a zero frame 1 and two empty slots."""

    def read_page(self, si: s11vuc.SysInfo, ce: int, block: int, page: int) -> tuple[bytes, bytes]:
        if (ce, block, page) != (0, 7, 0):
            return super().read_page(si, ce, block, page)
        meta = bytearray(512)
        struct.pack_into("<H", meta, 5, 2)
        for fr, fi in enumerate((4, 1, 0, 0)):
            struct.pack_into("<I", meta, 0x10 + 0x10 * fr, fi * 8)
        return frame(4) + bytes(3 * 4096), bytes(meta)


def run(
    name: str,
    *args: str,
    drive: type[Burner] = Burner,
    model: str = "SATABURN",
    **world: object,
) -> tuple[str | int | None, str]:
    """Run a scanner as a script over the fake drive and return its exit code and stdout."""
    sys.modules["s11vuc"] = types.SimpleNamespace(
        VucError=VucError,
        VucNoRegisters=VucNoRegisters,
        sgio=types.SimpleNamespace(SgioError=SgioError),
        Drive=lambda: drive(**world),
        identity=lambda _: (model, "BM", ""),
    )
    for cached in ("blockscan", "recover"):  # imported by a scanner, they bind the fake drive module of their first run
        sys.modules.pop(cached, None)
    sys.argv = [name, *args]
    stdout = io.StringIO()
    rc = None
    with contextlib.redirect_stdout(stdout):
        try:
            runpy.run_path(os.path.join(HERE, name + ".py"), run_name="__main__")
        except SystemExit as e:
            rc = e.code
    return rc, stdout.getvalue()


def run_logged(name: str, **world: object) -> tuple[str | int | None, str, str]:
    """Run a scanner and return its exit code, stdout and log."""
    LOGGED.seek(0)
    LOGGED.truncate()
    return (*run(name, **world), LOGGED.getvalue())


def read(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def loaded(path: str) -> object:
    """Content of a scan output. A pickle is loaded because its set order can differ."""
    return pickle.loads(read(path)) if path.endswith(".pkl") else read(path)


def done_blocks(path: str) -> Any:
    return (pickle.loads if path.endswith(".pkl") else json.loads)(read(path))["done"]


def reference(out: str) -> str:
    img = os.path.join(out, "reference.img")
    with open(img, "wb") as f:
        f.writelines(frame(fi) for fi in range(FRAMES))
    return img


def test_candidate_scan(out: str) -> None:
    log, state = (os.path.join(out, "re", n) for n in ("cand-scan.bin", "cand-scan-state.json"))
    assert run("candidate_scan")[0] == 0
    full = read(log)
    os.remove(log)
    os.remove(state)

    assert run("candidate_scan", term_at=410)[0] == 3
    assert json.loads(read(state))["log_off"] == os.path.getsize(log) < len(full)

    # the resume ends the pass, and a stop during the last block leaves nothing to resume
    assert run("candidate_scan", term_at=LAST)[0] == 0
    assert read(log) == full


def test_candidate_journal(out: str) -> None:
    trace: list[str] = []
    with contextlib.suppress(KeyboardInterrupt):
        run("candidate_scan", kill_at=30, trace=trace)
    assert trace.count("sync") == 1  # the checkpoint at 20 blocks survives the kill

    # a hang, a SIGTERM stop and a finished pass send no command after the last sync
    for rc, world in ((2, {"hang_at": 40}), (3, {"term_at": 50}), (0, {})):
        trace = []
        assert run("candidate_scan", trace=trace, **world)[0] == rc
        assert trace[-2:] == ["sync", "close"] and trace[-3] != "sync", world  # a single checkpoint at the end

    # a refused start reaches no checkpoint, so only the close syncs the commands it sent.
    # A log shorter than its checkpoint, or without its state file, is refused and kept as it is
    log_scanners = [
        ("candidate_scan", "cand-scan.bin", "cand-scan-state.json"),
        ("cand3_scan", "cand3-scan.bin", "cand3-scan-state.json"),
    ]
    for name, log_name, state_name in log_scanners:
        log = os.path.join(out, "re", log_name)
        state = os.path.join(out, "re", state_name)
        assert run(name)[0] == 0
        cut = json.loads(read(state))["log_off"] - 1
        os.truncate(log, cut)
        trace = []
        assert "shorter" in str(run(name, trace=trace)[0]), name
        assert trace == ["close"] and os.path.getsize(log) == cut, name
        os.remove(state)
        trace = []
        assert "without" in str(run(name, trace=trace)[0]), name
        assert trace == ["close"] and os.path.getsize(log) == cut, name


def test_ceiling_full(out: str) -> None:
    ck = os.path.join(out, "ceiling-full-ckpt.pkl")
    img = reference(out)
    rc, report = run("ceiling_full", img)
    assert rc is None and "full ceiling" in report
    # hole_char.py reads this checkpoint. Its argument, one below the stored total, replaces that total
    hole_char = os.path.join(HERE, "..", "..", "analysis", "raw-scan", "hole_char.py")
    expected = CE * BLOCKS - 1
    env = {**os.environ, "S11_REFERENCE": img}
    r = subprocess.run(
        [sys.executable, "-I", "-B", hole_char, str(expected)],
        env=env,
        capture_output=True,
        text=True,
    )
    assert (
        r.returncode == 0
        and f"checkpoint blocks: {CE * BLOCKS} of {expected}" in r.stdout
    ), r.stdout + r.stderr
    full = pickle.loads(read(ck))
    os.remove(ck)

    assert run("ceiling_full", img, term_at=410) == (3, "")
    assert len(pickle.loads(read(ck))["done"]) == 411  # the block in progress is finished and saved

    assert run("ceiling_full", img, term_at=LAST) == (None, report)
    assert pickle.loads(read(ck)) == full
    os.remove(ck)

    # len(done) hits each multiple of 300 on a skipped block. A save tied to multiples would never fire
    try:
        run("ceiling_full", img, skip=(299, 599), kill_at=620)
    except KeyboardInterrupt:
        pass
    assert len(pickle.loads(read(ck))["done"]) == 601


def test_ceiling_test(out: str) -> None:
    img = reference(out)
    rc, report = run("ceiling_test", img)
    assert rc is None and "exists): 0 " not in report
    # copies naming different sectors of one frame count as one entry
    assert run("ceiling_test", img, scatter=True) == (None, report)
    # an FTL header on page 0 skips the block like a failed page 0. Blocks 266 and 635 are sampled
    skipped = run("ceiling_test", img, skip=(266, 635))
    assert (
        skipped == run("ceiling_test", img, fail={(266, 0), (635, 0)})
        and skipped != (None, report)
    )


def test_frame_zero(out: str) -> None:
    img = reference(out)
    report = run("ceiling_full", img, drive=Origin)[1]
    assert "seen: 4)" in report and "exists): 4 = 100.00%" in report, report
    report = run("ceiling_test", img, drive=Origin)[1]
    # erased pages name LBA 0 too. A second copy would mean one got through
    assert "sample 4 unique" in report and "exists): 4 = 100.0%" in report and "the sample (0)" in report, report
    for name, image in (("recover", "recover-logical.img"), ("build_u24", "recover-u24.img")):
        run(name, drive=Origin)
        assert read(os.path.join(out, image))[:4096] == frame(0)


def test_image_scan(out: str) -> None:
    image_scanners = [
        ("recover", "recover-logical.img", "recover-bestseq.bin", "recover-state.json"),
        ("build_u24", "recover-u24.img", "u24-best.bin", "u24-state.json"),
    ]
    for name, *outputs in image_scanners:
        image, table, state = (os.path.join(out, n) for n in outputs)
        assert run(name) == (None, image + "\n")
        full = read(image)
        for path in (image, table, state):
            os.remove(path)

        assert run(name, term_at=410) == (3, "")
        assert len(json.loads(read(state))["done"]) == 411  # the block in progress is finished and saved
        trace: list[str] = []
        # SIGHUP and Ctrl-C stop the same way, and a clean resume reads each remaining page once
        for sig in (signal.SIGHUP, signal.SIGINT):
            assert run(
                name,
                term_at=420 if sig == signal.SIGHUP else 430,
                term_sig=sig,
            ) == (3, ""), sig
        assert len(json.loads(read(state))["done"]) == 431
        assert run(name, trace=trace) == (None, image + "\n")
        assert trace.count("try") == (CE * BLOCKS - 431) * PAGES, trace.count("try")
        for path in (image, table, state):
            os.remove(path)
        # a signal the parent ignores (nohup) does not stop the scan
        ignored = signal.signal(signal.SIGHUP, signal.SIG_IGN)
        try:
            assert run(name, term_at=410, term_sig=signal.SIGHUP) == (None, image + "\n")
        finally:
            signal.signal(signal.SIGHUP, ignored)
        for path in (image, table, state):
            os.remove(path)
        assert run(name, term_at=410) == (3, "")

        # the resume ends the pass, and a stop during the last block leaves nothing to resume
        assert run(name, term_at=LAST) == (None, image + "\n")
        assert read(image) == full

        renames: list[str]
        # a kill or a lost drive inside a block, or a crash between the two renames, resume to the same image
        real_replace, renames = os.replace, []

        def crash_after_table(a: str, b: str) -> None:
            if renames and renames[-1] == "crashed":
                raise KeyboardInterrupt
            real_replace(a, b)
            renames.append(os.path.basename(b))
            if renames.count(os.path.basename(table)) == 3:  # the table of the second periodic save is out, its state is not
                renames.append("crashed")
                raise KeyboardInterrupt

        # blocks from 42 on are skipped, so the frames of blocks 0-39 come only from the image the stop left.
        # Block 41 holds stale copies: they lose only if the resume keeps the saved best-key table
        tail, stale = range(42, LAST + 1), dict(old=(41,))
        for path in (image, table, state):
            os.remove(path)
        assert run(name, skip=tail, **stale) == (None, image + "\n")
        short = read(image)
        # saved blocks: the kill keeps the checkpoint at 40, the hang saves 41, the crash leaves the state of 20
        interruptions = [
            (dict(kill_at=41), None, 40),
            (dict(hang_at=41), None, 41),
            ({}, crash_after_table, 20),
        ]
        for world, patch, saved in interruptions:
            for path in (image, table, state):
                os.remove(path)
            renames.clear()
            with (
                contextlib.suppress(KeyboardInterrupt, OSError),
                (mock.patch.object(os, "replace", patch) if patch else contextlib.nullcontext()),
            ):
                run(name, skip=tail, **stale, **world)
            assert patch is None or "crashed" in renames, renames
            assert len(json.loads(read(state))["done"]) == saved, (name, world)
            assert run(name, skip=tail, **stale) == (None, image + "\n")
            assert read(image) == short, (name, world)


def open_up(out: str) -> None:
    """Set a permissive umask and give the directory and its files the modes an earlier run leaves under it."""
    os.umask(0o002)
    os.chmod(out, 0o775)
    for entry in os.scandir(out):
        os.chmod(entry.path, 0o664)


def modes(out: str) -> tuple[int, set[int]]:
    return (
        os.stat(out).st_mode & 0o777,
        {os.stat(entry.path).st_mode & 0o777 for entry in os.scandir(out)},
    )


def test_owner_only(out: str) -> None:
    for name in ("recover", "build_u24"):
        open_up(out)
        assert run(name, term_at=410)[0] == 3
        assert modes(out) == (0o700, {0o600}), name
        open_up(out)
        assert run(name)[0] is None
        assert modes(out) == (0o700, {0o600}), name
        for entry in os.scandir(out):
            os.remove(entry.path)


def test_skipped_multiple(out: str) -> None:
    # len(done) hits 20 and 40 on skipped blocks. A save tied to multiples would miss the kill
    state_files = [
        ("candidate_scan", "re/cand-scan-state.json"),
        ("recover", "recover-state.json"),
        ("build_u24", "u24-state.json"),
    ]
    for name, state in state_files:
        with contextlib.suppress(KeyboardInterrupt):
            run(name, skip=(19, 39), kill_at=45)
        assert len(json.loads(read(os.path.join(out, state)))["done"]) == 41, name


def test_summary_page(out: str) -> None:
    img = reference(out)
    # a kept summary page would outbid the real frames 0-3
    copies = b"".join(map(frame, range(8)))
    for name, image in (("recover", "recover-logical.img"), ("build_u24", "recover-u24.img")):
        run(name, drive=Summary)
        assert read(os.path.join(out, image))[:len(copies)] == copies, name
    report = run("ceiling_full", img, drive=Summary)[1]
    assert "seen: 8)" in report and report.count("8 = 100.00%") == 3, report
    report = run("ceiling_test", img, drive=Summary)[1]
    assert (
        "sample 8 unique" in report
        and report.count("8 = 100.0%") == 3
        and "the sample (0)" in report
    ), report
    for name, log, size in (("candidate_scan", "cand-scan.bin", 26), ("cand3_scan", "cand3-scan.bin", 29)):
        assert run(name, drive=Summary)[0] == 0
        assert os.path.getsize(os.path.join(out, "re", log)) == 8 * size, name
    blocks = json.loads(read(os.path.join(out, "re", "cand3-scan-state.json")))["blocks"]
    assert sum(b["summary"] for b in blocks.values()) == blocks["0:7"]["summary"] == 1


def test_empty_slot(out: str) -> None:
    img = reference(out)
    # empty slots would outbid the real frame 0. The zero frame is a valid newer frame 1
    copies = frame(0) + bytes(4096) + b"".join(map(frame, (2, 3, 4)))
    for name, image in (("recover", "recover-logical.img"), ("build_u24", "recover-u24.img")):
        run(name, drive=PartlyFilled)
        assert read(os.path.join(out, image))[:len(copies)] == copies, name
    report = run("ceiling_full", img, drive=PartlyFilled)[1]
    assert (
        "seen: 5)" in report
        and "exists): 5 = 100.00%" in report
        and report.count("4 = 80.00%") == 2
    ), report
    report = run("ceiling_test", img, drive=PartlyFilled)[1]
    assert (
        "sample 5 unique" in report
        and "exists): 5 = 100.0%" in report
        and report.count("4 = 80.0%") == 2
    ), report
    assert "the sample (1)" in report, report  # only frame 1 has two copies: no empty slot reached frame 0
    for name, log, size in (("candidate_scan", "cand-scan.bin", 26), ("cand3_scan", "cand3-scan.bin", 29)):
        assert run(name, drive=PartlyFilled)[0] == 0
        assert os.path.getsize(os.path.join(out, "re", log)) == 8 * size, name


def test_arbiters(out: str) -> None:
    # equal seq: u16 keeps the copy read last (block 14), u24 the higher meta[4] (block 7)
    for name, image, winner in (("recover", "recover-logical.img", 14), ("build_u24", "recover-u24.img", 7)):
        run(name, drive=Ties)
        img = read(os.path.join(out, image))
        assert (
            img[4 * 4096:5 * 4096] == frame(winner)
            and img[5 * 4096:6 * 4096] == bytes(4096)
        ), name  # an erased page counts for neither key


def test_fill78(out: str) -> None:
    # a page 0 with the 0x78 fill marks a non-data block. The image scans skip it like an FTL header
    for name, image in (("recover", "recover-logical.img"), ("build_u24", "recover-u24.img")):
        images = []
        # the last block, so no later copy hides its frames. A page 0 failing once is judged by its second read
        worlds = [
            dict(skip=(LAST,)),
            dict(skip=(LAST,), header=bytes.fromhex("9283b669")),
            dict(fill78=(LAST,)),
            dict(skip=(LAST,), fail_once={(LAST, 0)}),
        ]
        for world in worlds:
            with tempfile.TemporaryDirectory() as again:
                os.environ["S11_OUTPUT"] = again
                assert run(name, **world)[0] is None, (name, world)
                images.append(read(os.path.join(again, image)))
        assert len(set(images)) == 1, name
    os.environ["S11_OUTPUT"] = out
    # cand3_scan drops only that page, and keeps a stats entry for a skipped FTL block
    assert run("cand3_scan", fill78=(7,), skip=(19,))[0] == 0
    blocks = json.loads(read(os.path.join(out, "re", "cand3-scan-state.json")))["blocks"]
    assert (
        blocks["0:7"]["p78"] == 1
        and blocks["0:7"]["rec"] == 4
        and blocks["0:19"].get("ftl") == 1
    ), (blocks["0:7"], blocks["0:19"])


def test_cand3_record_ties(out: str) -> None:
    # record 4 is block 7's copy of frame 4. A test-local layout pins the writer's field order and hash
    assert run("cand3_scan", drive=Ties)[0] == 0
    log = read(os.path.join(out, "re", "cand3-scan.bin"))
    digest = hashlib.blake2b(frame(7), digest_size=16).digest()
    assert struct.unpack_from("<IHBBHHB16s", log, 4 * 29) == (32, 9, 5, 0, 7, 0, 0, digest)


def test_cand3_record_burner(out: str) -> None:
    # with record 4 of Ties, each small field is nonzero in one record and each pair of them differs in one
    assert run("cand3_scan")[0] == 0
    log = read(os.path.join(out, "re", "cand3-scan.bin"))
    records = [
        (38, (312, 5, 0, 0, 4, 1, 2), frame(39)),  # ce 0, block 4, page 1, frame 2
        (2594, (96, 325, 0, 1, 4, 0, 2), frame(12)),  # ce 1, block 4, page 0, frame 2
    ]
    for index, fields, data in records:
        digest = hashlib.blake2b(data, digest_size=16).digest()
        assert struct.unpack_from("<IHBBHHB16s", log, index * 29) == (*fields, digest), index


def test_unread_blocks(out: str, name: str, result: str, state: str, rc: int | None) -> None:
    os.environ["S11_REFERENCE"] = reference(out)
    full_rc, report = run(name)
    assert full_rc == rc, name
    full = loaded(os.path.join(out, result))

    with tempfile.TemporaryDirectory() as again:
        os.environ["S11_OUTPUT"] = again
        trace: list[str] = []
        series_rc, stdout, logged = run_logged(name, fail=SERIES, trace=trace)
        assert (series_rc, stdout) == (3, ""), name
        assert "610 without a readable page, 1220 page read errors" in logged, logged
        assert len(done_blocks(os.path.join(again, state))) == 30, name
        # unread blocks advance the periodic checkpoint and journal sync too
        saves = CE * BLOCKS // (300 if name == "ceiling_full" else 20)
        assert saves <= trace.count("sync") <= saves + 1, name

        # a healthy re-run reads those blocks and matches a clean pass
        assert run(name) == (rc, report.replace(out, again)), name
        assert loaded(os.path.join(again, result)) == full, name


def test_failed_pages(out: str, name: str, _: str, state: str, rc: int | None) -> None:
    os.environ["S11_REFERENCE"] = reference(out)
    # page 0 counts once even where a scanner reads it twice
    full_rc, stdout, logged = run_logged(name, fail={(5, 0), (7, 1)})
    assert full_rc == 4 and "page read errors 2" in logged, logged
    assert (
        "finished with 2 lost pages" in logged
        and (name == "ceiling_full" or stdout == "")
    ), name
    assert len(done_blocks(os.path.join(out, state))) == CE * BLOCKS, name
    # the state keeps the sum, so a later run cannot report success
    assert run(name)[0] == 4, name


def test_lost_before_series(out: str, name: str, _: str, state: str, rc: int | None) -> None:
    os.environ["S11_REFERENCE"] = reference(out)
    # block 29 keeps one readable page, so it stays done and the resume skips it
    assert run(name, fail=SERIES | {(29, 1)})[0] == 3, name
    assert len(done_blocks(os.path.join(out, state))) == 30, name
    resumed_rc, _, logged = run_logged(name)
    assert resumed_rc == 4 and "finished with 1 lost pages" in logged, logged


def test_no_registers(out: str, name: str, _: str, state: str, rc: int | None) -> None:
    os.environ["S11_REFERENCE"] = reference(out)
    # a reply without registers is a hang: rc=2 with the blocks before it saved, no read after it, on page 0 as well
    for page in range(PAGES):
        with tempfile.TemporaryDirectory() as again:
            os.environ["S11_OUTPUT"] = again
            trace: list[str] = []
            assert run(name, noregs={(25, page)}, trace=trace)[0] == 2, (name, page)
            assert "try" not in trace[trace.index("hang"):], (name, page, trace[-6:])
            done = {tuple(b) for b in done_blocks(os.path.join(again, state))}
            assert (0, 25) not in done and len(done) == 25, (name, len(done))
            # a healthy re-run reads that block and ends the pass without a lost page
            assert run(name)[0] == rc, name
    # transport errors (OSError, SgioError) are hangs. A bug is no hang: it ends the run without rc=2
    for exc in (OSError, SgioError):
        with tempfile.TemporaryDirectory() as again:
            os.environ["S11_OUTPUT"] = again
            trace = []
            assert run(name, hang_at=25, hang_exc=exc, trace=trace)[0] == 2, (name, exc)
            assert "try" not in trace[trace.index("hang"):], (name, exc)
    with tempfile.TemporaryDirectory() as again:
        os.environ["S11_OUTPUT"] = again
        try:
            run(name, bug_at=25)
        except AssertionError as e:
            assert "a bug" in str(e), e
        else:
            raise AssertionError(f"{name}: a bug ended as a hang")


def test_not_burner(out: str, name: str, result: str, state: str, rc: int | None) -> None:
    os.environ["S11_REFERENCE"] = reference(out)
    # a drive outside burner mode gets no page read, whatever its firmware revision says
    trace: list[str] = []
    refused = run(name, model="SATAFIRM   S11", trace=trace)[0]
    assert "not burner" in str(refused) and "read" not in trace, (name, refused, trace)


def test_sample_no_registers(out: str) -> None:
    img = reference(out)
    # with 8 pages the sample reads pages 0 and 4. No registers on either must end the run
    with mock.patch.dict(globals(), PAGES=8):
        for page in (0, 4):
            try:
                run("ceiling_test", img, noregs={(7, page)})
            except VucNoRegisters:
                continue
            raise AssertionError(f"a reply without registers on page {page} was counted as a lost page")


def test_unread_counter(out: str) -> None:
    assert run("cand3_scan", fail={(5, 1), (7, 0), (7, 1)})[0] == 3
    st = json.loads(read(os.path.join(out, "re", "cand3-scan-state.json")))
    assert st["blocks"]["0:5"]["vuc_err"] == 1 and st["blocks"]["0:7"]["vuc_err"] == PAGES
    assert [0, 5] in st["done"] and [0, 7] not in st["done"]


def test_failed_state_write(out: str) -> None:
    log, state = (os.path.join(out, "re", n) for n in ("cand3-scan.bin", "cand3-scan-state.json"))
    assert run("cand3_scan")[0] == 0
    full = read(log)
    os.remove(log)
    os.remove(state)
    with contextlib.suppress(KeyboardInterrupt):
        run("cand3_scan", kill_at=30)
    good = read(state)

    # the state fits the write buffer, so ENOSPC shows only on flush
    os.symlink("/dev/full", state + ".tmp")
    try:
        run("cand3_scan")
    except OSError as e:
        assert e.errno == errno.ENOSPC, e
    else:
        raise AssertionError("a failed state write was swallowed")
    assert read(state) == good

    os.remove(state + ".tmp")
    assert run("cand3_scan")[0] == 0
    assert read(log) == full


def test_state_sync(out: str) -> None:
    real_replace = os.replace
    synced: list[int]
    renamed: list[str]
    synced, renamed = [], []

    def replace(a: str, b: str) -> None:
        assert synced[-1] == os.stat(a).st_ino, b  # the last fsync hit the file this rename publishes
        real_replace(a, b)
        renamed.append(os.path.basename(b))

    with (
        mock.patch.object(os, "fsync", lambda fd: synced.append(os.fstat(fd).st_ino)),
        mock.patch.object(os, "replace", replace),
    ):
        run("candidate_scan")
        run("ceiling_full", reference(out))
    assert {"cand-scan-state.json", "ceiling-full-ckpt.pkl"} <= set(renamed), renamed


def test_hang_sum(out: str) -> None:
    os.environ["S11_REFERENCE"] = reference(out)
    for name, *_ in SCANNERS:
        assert run_logged(name, fail={(5, 1)}, hang_at=40)[0] == 2, name
        assert "page read errors 1" in LOGGED.getvalue(), name


def test_import(out: str) -> None:
    os.environ["S11_REFERENCE"] = reference(out)
    missing = os.environ["S11_OUTPUT"] = os.path.join(out, "missing")
    for name, *_ in SCANNERS:
        sys.modules["s11vuc"] = types.SimpleNamespace()
        runpy.run_path(os.path.join(HERE, name + ".py"), run_name="imported")
        assert not os.path.exists(missing), name
    for name, result, *_ in SCANNERS:
        run(name)
        assert os.path.exists(os.path.join(missing, result)), name


def test_wrapper() -> None:
    wrappers = ["run_candidate_scan.sh", "run_cand3.sh"]
    for wrapper in wrappers:
        with open(os.path.join(HERE, wrapper)) as f:
            script = re.sub(r"^python3-rawio .*$", "(exit 3)", f.read(), flags=re.MULTILINE)
        assert "python3-rawio" not in script, wrapper  # the real interpreter stays out of this test
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
        assert r.returncode == 3 and "scan done" not in r.stdout, wrapper


def main() -> None:
    logging.basicConfig(stream=LOGGED, level=logging.INFO)  # config.setup_logging() keeps this handler. The log stays off the console
    os.environ.update(S11_TOTAL_SECTORS=str(FRAMES * 8))
    plain_tests = [
        test_candidate_scan,
        test_candidate_journal,
        test_ceiling_full,
        test_ceiling_test,
        test_frame_zero,
        test_image_scan,
        test_owner_only,
        test_skipped_multiple,
        test_summary_page,
        test_empty_slot,
        test_unread_counter,
        test_failed_state_write,
        test_state_sync,
        test_hang_sum,
        test_import,
        test_sample_no_registers,
        test_arbiters,
        test_fill78,
        test_cand3_record_ties,
        test_cand3_record_burner,
    ]
    plain = [(test, ()) for test in plain_tests]
    per_scanner_tests = [
        test_unread_blocks,
        test_failed_pages,
        test_lost_before_series,
        test_no_registers,
        test_not_burner,
    ]
    per_scanner = [(test, scanner) for test in per_scanner_tests for scanner in SCANNERS]
    for test, args in plain + per_scanner:
        with tempfile.TemporaryDirectory() as out:
            os.environ["S11_OUTPUT"] = out
            test(out, *args)
    test_wrapper()
    print("selftest OK")


if __name__ == "__main__":
    main()

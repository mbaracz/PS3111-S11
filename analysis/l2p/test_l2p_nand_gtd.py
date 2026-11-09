#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from typing import NamedTuple
from unittest import mock

RECORDS = 1365  # 3-word records in a 4096-word page
KEYS = range(1000, 1000 + RECORDS)
POINTERS = range(5000000, 5000000 + RECORDS)
FRAMES = KEYS[-1] + 1  # the tool's FRAMES, set through S11_TOTAL_SECTORS below

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
os.environ["S11_TOTAL_SECTORS"] = str(8 * FRAMES)
import l2p_nand_gtd as gtd  # noqa: E402


class Frame(NamedTuple):
    ce: int
    blk: int
    pg: int
    fr: int
    phys_index: int


class Phases(NamedTuple):
    key: int
    pointer: int


class Inversion(NamedTuple):
    pair_coverage: int
    runs_ok: int
    runs_tot: int
    n: int


class Run(NamedTuple):
    positions: list[int]
    indexes: list[int]
    why: str
    expected: Inversion


def interleave(*columns: Iterable[int]) -> list[int]:
    """Words of 3-word records, one column per field in word order."""
    return [word for record in zip(*columns) for word in record]


def resident(positions: list[int], indexes: list[int]) -> list[tuple[int, int, int, int, int, int]]:
    """load_resident() tuples for frames at blk*4+fr positions, fi in list order."""
    return [
        (0, pos // 4, 0, pos % 4, fi, index)
        for fi, (pos, index) in enumerate(zip(positions, indexes))
    ]


def thresholds_selftest() -> None:
    """Check the status nibbles, the record thresholds and layouts, the key limit and the run limits."""
    for nibble in range(16):
        assert gtd.valid_entry(nibble << 28) == (nibble in (0x6, 0x7, 0xE, 0xF)), f"status nibble {nibble:#x}"

    def key_copies(near: int) -> list[int]:
        """A key~ column 1000 off the key, except in the last near records, where it equals the key."""
        return [key if i >= RECORDS - near else key + 1000 for i, key in enumerate(KEYS)]

    def v_keys(falling: int) -> list[int]:
        """Keys that fall over the first falling pairs and rise after."""
        return [KEYS[0] + abs(i - falling) for i in range(RECORDS)]

    keys_15_up = [key + 15 for key in KEYS]
    keys_16_up = [key + 16 for key in KEYS]
    doubled = [KEYS[0] + i // 2 for i in range(RECORDS)]
    shifted = [key + 1 for key in KEYS]
    pages = [
        (interleave(KEYS, KEYS, POINTERS), Phases(key=0, pointer=2), "(key, key~, pointer) records"),
        (interleave(POINTERS, KEYS, KEYS), Phases(key=1, pointer=0), "(pointer, key, key~) records"),
        (interleave(KEYS, POINTERS, key_copies(900)), Phases(key=0, pointer=1), "900 near-equal keys are enough"),
        (interleave(KEYS, POINTERS, key_copies(899)), None, "899 near-equal keys are too few"),
        (interleave(POINTERS, KEYS, key_copies(899)), None, "899 near-equal keys at phases 1, 2 are too few"),
        (interleave(KEYS, POINTERS, keys_15_up), Phases(key=0, pointer=1), "keys 15 apart are near-equal"),
        (interleave(KEYS, POINTERS, keys_16_up), None, "keys 16 apart are not near-equal"),
        (interleave(v_keys(114), POINTERS, v_keys(114)), Phases(key=0, pointer=1), "1250 sorted key pairs are enough"),
        (interleave(v_keys(115), POINTERS, v_keys(115)), None, "1249 sorted key pairs are too few"),
        (interleave(doubled, POINTERS, doubled), Phases(key=0, pointer=1), "equal neighbour keys count as sorted"),
        (interleave(KEYS, POINTERS, KEYS), Phases(key=0, pointer=1), "key limit is exclusive"),
        (interleave(shifted, POINTERS, shifted), None, "key past the frame count"),
    ]
    for words, expected, why in pages:
        assert gtd.detect_records(words) == expected, why

    runs = [
        Run(positions=[1, 0, 3], indexes=[13, 10, 15], why="in index order gap 2 joins a run, gap 3 splits it",
            expected=Inversion(pair_coverage=2, runs_ok=0, runs_tot=0, n=3)),
        Run(positions=[28, 30, 32], indexes=[20, 22, 24], why="each frame joins the one before, slope 2/2",
            expected=Inversion(pair_coverage=3, runs_ok=1, runs_tot=1, n=3)),
        Run(positions=[38, 37, 37], indexes=[32, 30, 31], why="two equal first positions give no slope",
            expected=Inversion(pair_coverage=3, runs_ok=0, runs_tot=0, n=3)),
        Run(positions=[0, 600000, 1199999], indexes=[100, 101, 102], why="1.7e-6 off the slope breaks the run",
            expected=Inversion(pair_coverage=3, runs_ok=0, runs_tot=1, n=3)),
    ]
    for run in runs:
        assert gtd.invert_runs(resident(run.positions, run.indexes)) == run.expected, run.why
    print("thresholds OK (status nibbles, record layouts and counts, key limit, runs)")


def selftest() -> None:
    """Check the parsers and the report on synthetic files."""
    records = interleave(KEYS, POINTERS, KEYS)  # (key, pointer, key~)
    noise = [i * 2654435761 % 2**32 for i in range(4096)]
    # a rising run, a falling run, a run against the model and a lone frame
    frames = [Frame(ce=0, blk=100 + i // 4, pg=0, fr=i % 4, phys_index=1400 + i) for i in range(5)]
    frames += [Frame(ce=2, blk=200, pg=0, fr=i, phys_index=8200 - i) for i in range(3)]
    frames += [
        Frame(ce=0, blk=300, pg=0, fr=0, phys_index=20000),
        Frame(ce=0, blk=300, pg=0, fr=1, phys_index=20001),
        Frame(ce=0, blk=500, pg=0, fr=0, phys_index=20002),
        Frame(ce=0, blk=600, pg=0, fr=0, phys_index=40000),
    ]
    words = [0] + [0x60000000 | f.phys_index for f in frames] + [0x55555555, 0x63000000]  # word 0 sits below BASE=1
    pairs = [dict(ce=f.ce, blk=f.blk, pg=f.pg, fr=f.fr, lba=8 * fi) for fi, f in enumerate(frames)]
    # a marker, an index out of range and a frame past the end of the dump
    pairs += [
        dict(ce=0, blk=1, pg=0, fr=0, lba=8 * fi)
        for fi in range(len(frames), len(frames) + 3)
    ]
    entry = struct.pack("<I", 0x60000001)

    with tempfile.TemporaryDirectory() as tmp:

        def put(name: str, data: bytes) -> None:
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(data)

        paths = {k: os.path.join(tmp, k) for k in ("SRAM_FULL", "SRAM_WIDE", "PAIRS", "TRUTH")}
        # PHYS_MAX pinned: 0x63000000 in words must stay out of range under any S11_PHYS_FRAMES
        with mock.patch.multiple(gtd, BASE=1, DUMP=tmp, PHYS_MAX=0x3000000, **paths):  # type: ignore[call-overload]
            put("page.bin", struct.pack("<4096I", *records, 0))
            assert gtd.page_words("page.bin") == (*records, 0), "stored page changed on the way in"
            det = gtd.detect_records(gtd.page_words("page.bin"))
            assert det == (0, 1), f"record format (key,pointer) changed: {det}"
            assert gtd.detect_records(noise) is None, "noise taken for records"
            # the truth pairs are optional and add to the controlled pairs
            put("SRAM_FULL", struct.pack(f"<{len(words)}I", *words))
            put("PAIRS", json.dumps(pairs[:8]).encode())
            assert len(gtd.load_resident()) == 8, "controlled pairs alone"
            put("TRUTH", json.dumps(pairs[8:]).encode())
            # the affine model holds on both signs. Only the run against it fails.
            assert gtd.invert_runs(gtd.load_resident()) == (11, 2, 3, 12), "inversion model"
            # a GTD bin counts above 2000 valid entries
            put("SRAM_WIDE", bytes(16384) + entry * 2001 + bytes(8380) + entry * 2000 + bytes(8384))
            assert gtd.gtd_map() == (4096, 8192, 1), "GTD bounds"

            put("noise.bin", struct.pack("<4096I", *noise))
            put("page2.bin", struct.pack("<4096I", *interleave(KEYS, KEYS, POINTERS), 0))
            report = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["l2p_nand_gtd.py"]),
                contextlib.redirect_stdout(report),
            ):
                gtd.main()
            assert report.getvalue().splitlines() == [
                "NAND: 3 pages, with sorted (key,pointer) records: ~2",
                "GTD: L2P cache in sram-wide = words 4096..8192 (1 fragments of 4096w)",
                "inversion: 12 resident pairs, in runs>=2: 11 (92%), "
                "affine model index=base+/-(blk*4+fr) OK on 2/3 runs>=3",
            ], report.getvalue()
            with mock.patch.object(sys, "argv", ["l2p_nand_gtd.py", "selftest"]):
                try:
                    gtd.main()
                except SystemExit as e:
                    assert e.code == gtd.__doc__, e.code
                else:
                    raise AssertionError("an argument was accepted")

            put("SRAM_FULL", struct.pack("<I", 0x6000ABCD))
            put(
                "PAIRS",
                json.dumps([dict(ce=1, blk=7, pg=2, fr=3, lba=8 * fi) for fi in range(2)]).encode(),
            )
            with mock.patch.object(gtd, "BASE", -1):
                assert gtd.load_resident() == [(1, 7, 2, 3, 1, 0xABCD)], "word 0 is in range, word -1 is not"
            put("SRAM_WIDE", entry * 2000)
            assert gtd.gtd_map() == (None, None, 0), "no GTD bin"
            put("SRAM_WIDE", bytes(8380) + entry * 2001)
            assert gtd.gtd_map() == (0, 4096, 1), "the last word of a bin counts"
            put("SRAM_WIDE", entry * 4096 + bytes(16384) + entry * 4096)
            assert gtd.gtd_map() == (0, 12288, 2), "GTD bounds run from the first to the last bin"
    print("selftest OK (page form, record format, optional truth pairs, inversion model, GTD bounds, report)")


def script_selftest() -> None:
    """Run the tool as a script on its real input names, under an S11_OUTPUT relative to the working directory."""
    inputs = {
        "l2p-dump/page.bin": struct.pack("<4096I", *interleave(KEYS, POINTERS, KEYS), 0),
        "sram-l2p-full.bin": bytes(4 * gtd.BASE) + struct.pack("<2I", 0x60000000 | 500, 0x60000000 | 501),
        "l2p-controlled-pairs.json": json.dumps([dict(ce=0, blk=9, pg=0, fr=0, lba=0)]).encode(),
        "l2p-truth-pairs.json": json.dumps([dict(ce=0, blk=9, pg=0, fr=1, lba=8)]).encode(),
        "sram-wide.bin": struct.pack("<I", 0x60000001) * 2001,
    }
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "out", "l2p-dump"))
        for name, data in inputs.items():
            with open(os.path.join(tmp, "out", name), "wb") as f:
                f.write(data)
        env = dict(os.environ, S11_OUTPUT="out", S11_PHYS_FRAMES=str(0x3000000))
        p = subprocess.run(
            [sys.executable, "-I", "-B", gtd.__file__],
            cwd=tmp,
            env=env,
            capture_output=True,
            text=True,
        )
    assert p.returncode == 0 and not p.stderr, p.stderr
    assert p.stdout.splitlines() == [
        "NAND: 1 pages, with sorted (key,pointer) records: ~1",
        "GTD: L2P cache in sram-wide = words 0..4096 (1 fragments of 4096w)",
        "inversion: 2 resident pairs, in runs>=2: 2 (100%), affine model index=base+/-(blk*4+fr) OK on 0/0 runs>=3",
    ], p.stdout
    print("script OK (real input names, relative S11_OUTPUT)")


if __name__ == "__main__":
    thresholds_selftest()
    selftest()
    script_selftest()

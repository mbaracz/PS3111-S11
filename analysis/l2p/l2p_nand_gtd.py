#!/usr/bin/env python3
"""
l2p_nand_gtd.py: classify NAND L2P pages, find the L2P cache (GTD) in SRAM, and test index -> (ce,blk,pg,fr) inversion.
Inversion model: inside one superblock run, index = base +/- (blk*4 + fr). Base and sign vary per superblock.

Input:
  <S11_OUTPUT>/l2p-dump/*.bin            plaintext NAND pages from recovery/l2p/l2p_normal.py
  <S11_OUTPUT>/sram-l2p-full.bin         28 MiB SRAM @0x60000400 (BASE anchor)
  <S11_OUTPUT>/sram-wide.bin             28 MiB SRAM @0x60000000
  <S11_OUTPUT>/l2p-controlled-pairs.json pairs (ce,blk,pg,fr)->lba from recovery/l2p/collect_l2p.py
  <S11_OUTPUT>/l2p-truth-pairs.json      optional, same format, no tool here writes it

Pages saved by an older l2p_normal.py are xor0561-scrambled. Unscramble a copy first.

    python3 -I analysis/l2p/l2p_nand_gtd.py           # report
"""

from __future__ import annotations

import os
import glob
import json
import struct
import sys
from collections.abc import Callable, Sequence

sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from l2p_decode import BASE

OUT = config.output_path()
DUMP = os.path.join(OUT, "l2p-dump")
SRAM_FULL = os.path.join(OUT, "sram-l2p-full.bin")
SRAM_WIDE = os.path.join(OUT, "sram-wide.bin")
PAIRS = os.path.join(OUT, "l2p-controlled-pairs.json")
TRUTH = os.path.join(OUT, "l2p-truth-pairs.json")

MASK = 0x0FFFFFFF
PHYS_MAX = config.phys_frames()
FRAMES = config.total_sectors() // 8  # limit of the logical record key


def page_words(fn: str) -> tuple[int, ...]:
    """Convert a stored NAND page to 4096 uint32 words."""
    return struct.unpack("<4096I", open(os.path.join(DUMP, fn), "rb").read())


def valid_entry(e: int) -> bool:
    """Return True if the word looks like an SRAM L2P entry (nibble 0x6/7/E/F, index < PHYS_MAX)."""
    return (e >> 28) in (6, 7, 0xE, 0xF) and (e & MASK) < PHYS_MAX


def detect_records(w: Sequence[int]) -> tuple[int, int] | None:
    """Return (key_phase, pointer_phase) of sorted 3xuint32 (key, pointer, key~) records in w, or None."""

    def neareq(a: int, b: int) -> int:
        s, t = w[a::3], w[b::3]
        return sum(1 for i in range(min(len(s), len(t))) if abs(s[i] - t[i]) < 16)

    (ka, kb), score = max(
        {(0, 1): neareq(0, 1), (1, 2): neareq(1, 2), (0, 2): neareq(0, 2)}.items(),
        key=lambda kv: kv[1],
    )
    if score < 900:
        return None
    key = ka
    if sum(1 for i in range(len(w[key::3]) - 1) if w[key::3][i] <= w[key::3][i + 1]) < 1250:
        return None
    ptr = ({0, 1, 2} - {ka, kb}).pop()
    if max(w[key::3]) >= FRAMES:
        return None
    return key, ptr


def load_resident() -> list[tuple[int, int, int, int, int, int]]:
    """Return the pairs resident in SRAM at the BASE anchor as (ce,blk,pg,fr,fi,index) tuples."""
    sram = memoryview(open(SRAM_FULL, "rb").read()).cast("I")
    pairs = json.load(open(PAIRS))
    if os.path.exists(TRUTH):
        pairs += json.load(open(TRUTH))
    out = []
    for p in pairs:
        fi = p["lba"] // 8
        wd = BASE + fi
        if 0 <= wd < len(sram) and valid_entry(sram[wd]):
            out.append((p["ce"], p["blk"], p["pg"], p["fr"], fi, sram[wd] & MASK))
    return out


def invert_runs(res: list[tuple[int, int, int, int, int, int]]) -> tuple[int, int, int, int]:
    """Test index = base + sign*(blk*4+fr) on each contiguous index run and return (pair_coverage, runs_ok, runs_tot, n)."""
    res_sorted = sorted(res, key=lambda r: r[5])
    runs, cur = [], [res_sorted[0]]
    for r in res_sorted[1:]:
        if abs(r[5] - cur[-1][5]) <= 2:
            cur.append(r)
        else:
            runs.append(cur)
            cur = [r]
    runs.append(cur)
    pos: Callable[[tuple[int, int, int, int, int, int]], int] = lambda r: r[1] * 4 + r[3]
    cover = sum(len(r) for r in runs if len(r) >= 2)
    ok = tot = 0
    for run in runs:
        if len(run) < 3:
            continue
        run = sorted(run, key=lambda r: r[5])
        dp = pos(run[1]) - pos(run[0])
        if dp == 0:
            continue
        sign = (run[1][5] - run[0][5]) / dp
        good = all(
            abs((run[i][5] - run[0][5]) - sign * (pos(run[i]) - pos(run[0]))) < 1e-6
            for i in range(len(run))
        )
        tot += 1
        ok += good
    return cover, ok, tot, len(res)


def gtd_map() -> tuple[int, int, int] | tuple[None, None, int]:
    """Return the L2P cache bounds in sram-wide, from the 4096-word bins with over 2000 valid entries."""
    wide = memoryview(open(SRAM_WIDE, "rb").read()).cast("I")
    BIN = 4096
    hi = [
        s
        for s in range(0, len(wide), BIN)
        if sum(1 for x in wide[s : s + BIN] if valid_entry(x)) > 2000
    ]
    return (hi[0], hi[-1] + BIN, len(hi)) if hi else (None, None, 0)


def main() -> None:
    """Print the report, or the usage when given any argument."""
    if sys.argv[1:]:
        sys.exit(__doc__)
    pages = sorted(glob.glob(os.path.join(DUMP, "*.bin")))
    n_l2p = sum(1 for f in pages if detect_records(page_words(os.path.basename(f))))
    print(f"NAND: {len(pages)} pages, with sorted (key,pointer) records: ~{n_l2p}")
    lo, hi, nfrag = gtd_map()
    print(f"GTD: L2P cache in sram-wide = words {lo}..{hi} ({nfrag} fragments of 4096w)")
    res = load_resident()
    cover, ok, tot, n = invert_runs(res)
    print(f"inversion: {n} resident pairs, in runs>=2: {cover} ({100 * cover / n:.0f}%), "
          f"affine model index=base+/-(blk*4+fr) OK on {ok}/{tot} runs>=3")


if __name__ == "__main__":
    main()

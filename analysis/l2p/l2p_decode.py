#!/usr/bin/env python3
"""
l2p_decode.py: L2P entry primitives, a decoder for the anchored SRAM fragment, and a check against controlled pairs.
Entry: a 32-bit LE word. Its top 4 bits are the status (0x6/0x7/0xe/0xf).
The low 28 bits are the physical frame index in write order.

Limit (1): index -> (ce,blk,pg,fr) needs the firmware superblock map. decode_phys() raises NotImplementedError.
Limit (2): only a small part of the map is resident in SRAM, and there is no paging directory. Only the anchored fragment decodes.

Input: <S11_OUTPUT>/sram-l2p-full.bin and <S11_OUTPUT>/l2p-controlled-pairs.json from recovery/l2p/collect_l2p.py.
Optional: <S11_OUTPUT>/l2p-truth-pairs.json, same format, from an earlier normal-mode session. No tool here writes it.

    python3 -I analysis/l2p/l2p_decode.py        # self-test + validation
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Sequence
from typing import TypedDict

sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import config

OUT = config.output_path()
SRAM = os.path.join(OUT, "sram-l2p-full.bin")
PAIRS = os.path.join(OUT, "l2p-controlled-pairs.json")
TRUTH = os.path.join(OUT, "l2p-truth-pairs.json")

STATUS_SHIFT = 28
PHYS_MASK = 0x0FFFFFFF
VALID_STATUS = (0x6, 0x7, 0xE, 0xF)  # top nibble of real entries
PHYS_MAX = config.phys_frames()  # default 0x3000000, above the physical frame count 3*2192*1536*4
MARKERS = (0x55555555, 0x03FFFFFF, 0x03FFFFF0, 0x0007FFFF, 0xFFFFFFFF, 0x00000000)  # unmapped/stale

# Anchor ce0 b200 p0 f0 is fi 252303 at word 1419232. word = BASE + fi holds only inside that SRAM fragment.
ANCHOR_FI = 252303
ANCHOR_ENTRY = 0x608169C3
BASE = 1419232 - ANCHOR_FI  # = 1166929


class Pair(TypedDict):
    ce: int
    blk: int
    pg: int
    fr: int
    lba: int


class Validation(TypedDict):
    total: int
    inrange: int
    resident: int
    consistent: int
    resident_pct: float


def load_sram(path: str = SRAM) -> memoryview[int]:
    with open(path, "rb") as f:
        buf = f.read()
    return memoryview(buf).cast("I")  # host order, assumes a little-endian host


def status(entry: int) -> int:
    return entry >> STATUS_SHIFT


def phys_index(entry: int) -> int:
    """Return the physical frame index in write order."""
    return entry & PHYS_MASK


def is_entry(entry: int) -> bool:
    """Return True if the word looks like a real L2P entry."""
    if entry in MARKERS:
        return False
    return status(entry) in VALID_STATUS and phys_index(entry) < PHYS_MAX


def entry_at_fi(sram: Sequence[int], fi: int, base: int = BASE) -> int | None:
    """Return the entry for fi if it is resident in the anchored fragment, otherwise None."""
    w = base + fi
    if 0 <= w < len(sram):
        v = sram[w]
        if is_entry(v):
            return v
    return None


def decode_phys(entry: int) -> tuple[int, int, int, int]:
    """Map a physical index to (ce,blk,pg,fr). Always raises NotImplementedError because the superblock striping map is unknown."""
    raise NotImplementedError(
        "physical-index inversion needs the superblock allocation map and the firmware "
        "striping order (limit (1) in the header)"
    )


def _load_pairs() -> list[Pair]:
    out: list[Pair] = json.load(open(PAIRS))
    if os.path.exists(TRUTH):
        out += json.load(open(TRUTH))
    return out


def validate(sram: Sequence[int] | None = None, pairs: list[Pair] | None = None) -> Validation:
    """Count the controlled and truth pairs with a resident entry, and the subset with a +1 neighbour entry."""
    if sram is None:
        sram = load_sram()
    if pairs is None:
        pairs = _load_pairs()
    fimap = {p["lba"] // 8: (p["ce"], p["blk"], p["pg"], p["fr"]) for p in pairs}
    inrange = resident = consistent = 0
    for p in pairs:
        fi = p["lba"] // 8
        w = BASE + fi
        if not (0 <= w < len(sram)):
            continue
        inrange += 1
        v = entry_at_fi(sram, fi)
        if v is None:
            continue
        resident += 1
        # sequentially written neighbours have entries one apart
        if (fi + 1) in fimap and 0 <= w + 1 < len(sram):
            if sram[w + 1] - v == 1:
                consistent += 1
    total = len(pairs)
    pct = (100.0 * resident / inrange) if inrange else 0.0
    return dict(
        total=total,
        inrange=inrange,
        resident=resident,
        consistent=consistent,
        resident_pct=pct,
    )


def _selfcheck(sram: Sequence[int]) -> None:
    assert entry_at_fi(sram, ANCHOR_FI) == ANCHOR_ENTRY, "anchor L2P mismatch"
    assert status(0xE057D941) == 0xE and phys_index(0xE057D941) == 0x057D941
    assert not is_entry(0x55555555) and is_entry(0x608169C3)
    try:
        decode_phys(0x08169C3)
    except NotImplementedError:
        pass
    else:
        raise AssertionError("decode_phys should raise NotImplementedError")


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    sram = load_sram()
    print("SRAM words:", len(sram))
    _selfcheck(sram)
    print("self-test OK (anchor + primitives + inversion stub)")
    r = validate(sram)
    print(f"controlled pairs: {r['total']}, fi within the dump: {r['inrange']}")
    print(f"resident and valid entry: {r['resident']} ({r['resident_pct']:.1f}% of pairs in range)")
    print(f"consistent +1 with the sequential neighbour: {r['consistent']}")
    n_valid = sum(1 for v in sram if is_entry(v))
    print(f"valid L2P entries in SRAM: {n_valid} (~{100.0 * n_valid / 29_200_000:.1f}% of the 29.2 M fi of the whole map)")
    print("conclusion: full fi->(ce,blk,pg,fr) is blocked, see header (1) and (2).")

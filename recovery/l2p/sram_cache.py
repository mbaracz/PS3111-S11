"""sram_cache.py: the L2P cache window of sram-wide.bin, the normal-mode SRAM dump from capture_re.py.

classify() judges a page read against the cache values.
"""
from __future__ import annotations

import os
import struct
from collections.abc import Callable

# 384 fragments of L2P entries in the normal-mode SRAM dump, bytes 0x52c000..0xb2c000
CACHE = slice(1355776, 2928640)  # in 32-bit words
L2P_HITS = 50  # cache values a page must hold to count as an L2P page


def cache_values(out: str, phys_frames: int) -> set[int]:
    """L2P entry values in the cache window of <out>/sram-wide.bin. Exits when the file is missing or cut short."""
    path = os.path.join(out, "sram-wide.bin")
    if not os.path.exists(path):
        raise SystemExit(f"SRAM cache not found: {path} (run capture_re.py first)")
    wide = open(path, "rb").read()
    if len(wide) < CACHE.stop * 4:
        raise SystemExit(f"SRAM cache truncated: {path} has {len(wide)} B, the L2P cache window ends at {CACHE.stop * 4} B")
    words = struct.unpack_from(f"<{len(wide) // 4}I", wide)
    return {
        x
        for x in words[CACHE]
        if (x >> 28) in (0x6, 0x7, 0xE, 0xF) and 0 < (x & 0x0fffffff) < phys_frames
    }


def classify(raw: bytes, decode: Callable[[bytes], bytes], vals: set[int]) -> tuple[str, int]:
    """Verdict and hit count of a pSLC page: ("0x78", 0), ("erased", 0), or "L2P-DATA" or "data" with its hits.

    The hits are the 32-bit words of the first 16 KiB found in vals, raw or through decode (xor0561), whichever is more.
    """
    if raw[:64] == b"\x78" * 64:
        return "0x78", 0
    # FTL-meta pages can start with a zero or 0xFF run and carry content after it.
    if raw == bytes(len(raw)) or raw == b"\xff" * len(raw):
        return "erased", 0
    page = raw[:16384]
    # READ_FLASH returns plaintext. The xor0561 pass catches pages read back scrambled
    hit = max(sum(1 for x in struct.unpack("<4096I", p) if x in vals) for p in (page, decode(page)))
    return ("L2P-DATA" if hit >= L2P_HITS else "data"), hit

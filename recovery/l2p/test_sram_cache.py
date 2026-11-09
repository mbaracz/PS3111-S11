#!/usr/bin/env python3
from __future__ import annotations

import os
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sram_cache  # noqa: E402

START, STOP = 0x52c000 // 4, 0xb2c000 // 4  # the window in 32-bit words


def entry(nibble: int, phys: int) -> int:
    return nibble << 28 | phys


def selftest() -> None:
    kept = {
        START: entry(0x6, 1),
        START + 1: entry(0x7, 2),
        START + 2: entry(0xE, 3),
        STOP - 1: entry(0xF, 99),
    }
    dropped = {
        START - 1: entry(0x6, 4),
        STOP: entry(0x6, 5),
        START + 3: entry(0x5, 6),
        START + 4: entry(0x8, 7),
        START + 5: entry(0xD, 8),
        START + 6: entry(0x6, 0),
        START + 7: entry(0x6, 100),
    }
    sram = bytearray(4 * (STOP + 1))
    for word, value in {**kept, **dropped}.items():
        struct.pack_into("<I", sram, 4 * word, value)
    with tempfile.TemporaryDirectory() as out:
        path = os.path.join(out, "sram-wide.bin")
        open(path, "wb").write(sram)
        assert sram_cache.cache_values(out, 100) == set(kept.values())
        open(path, "wb").write(sram[:4 * STOP - 1])
        try:
            sram_cache.cache_values(out, 100)
        except SystemExit as e:
            assert "truncated" in str(e), e
        else:
            raise AssertionError("a dump cut short of the window gave values")
    print("selftest OK")


if __name__ == "__main__":
    selftest()

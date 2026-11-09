#!/usr/bin/env python3
from __future__ import annotations

import os
import struct
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pagemeta  # noqa: E402


def selftest() -> None:
    meta = bytearray(512)
    meta[4] = 0x7A
    struct.pack_into("<H", meta, 5, 0x1234)
    for fr in range(pagemeta.FRAMES):
        struct.pack_into("<I", meta, 0x10 + 0x10 * fr, 1000 + fr)
    assert pagemeta.seq16(meta) == 0x1234 and pagemeta.key24(meta) == 0x12347A
    assert [pagemeta.lba(meta, fr) for fr in range(pagemeta.FRAMES)] == [1000, 1001, 1002, 1003]
    assert not pagemeta.is_summary(meta) and pagemeta.is_summary(bytes(4) + pagemeta.SUMMARY_TAG)
    try:
        pagemeta.lba(bytes(0x40), 3)
    except struct.error:
        pass
    else:
        raise AssertionError("a short buffer gave an LBA")
    print("selftest OK")


if __name__ == "__main__":
    selftest()

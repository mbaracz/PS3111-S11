#!/usr/bin/env python3
"""pagemeta.py: fields of the 512 B metadata of a READ_FLASH page. A page is 16 KiB, four 4 KiB frames."""
from __future__ import annotations

import struct
from typing import cast

SKIP_HDR4 = {bytes.fromhex("e8ffff1f"), bytes.fromhex("9283b669")}  # page 0 of a non-data block (FTL meta or empty)
FILL78 = b"\x78" * 16  # what an unreadable (LDPC fail) page reads as
SUMMARY_TAG = b"\x33\x22\x11"  # meta[4:7] of a block summary page (seq 0x1122). Its LBA fields are garbage
FRAMES = 4


def seq16(meta: bytes | bytearray) -> int:
    """Block seq, u16 at meta+5. 0 marks an erased or unwritten page."""
    return cast(int, struct.unpack_from("<H", meta, 5)[0])


def key24(meta: bytes | bytearray) -> int:
    """u24 arbiter key meta[4:7]: seq16 above the meta[4] byte. That byte settles a seq tie."""
    return int.from_bytes(meta[4:7], "little")


def lba(meta: bytes | bytearray, fr: int) -> int:
    """LBA of frame fr (0-3), u32 at 0x10 + 0x10 * fr."""
    return cast(int, struct.unpack_from("<I", meta, 0x10 + 0x10 * fr)[0])


def is_summary(meta: bytes | bytearray) -> bool:
    return meta[4:7] == SUMMARY_TAG

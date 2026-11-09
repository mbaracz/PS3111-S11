#!/usr/bin/env python3
"""Phison PS3111 firmware image (.BIN): parsing, section decryption and per-section CRC-32 checks.

Based on the psychite description and code.
S11_XOR0561: path to the 16 KiB XOR-0561 stream, read when a section needs it.

    python3 -I s11fw.py info <file.BIN>
    python3 -I s11fw.py unpack <file.BIN> <directory>   # decrypted sections
"""

from __future__ import annotations

import functools
import os
import struct
import sys
from typing import Final, Literal, TypeAlias, TypedDict, cast

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402

SECTION_COUNT = 8
SRAM_SECTION: Final = 6  # burner section loaded into SRAM ("icode"), XOR 0xFF instead of CRC-16
SECTION_SEED = 0x55AA55AA
HEADER_SEED = 0x31113111


def _advance(state: int, width: int, poly: int, steps: int) -> int:
    mask, top = (1 << width) - 1, 1 << (width - 1)
    for _ in range(steps):
        fb = state & top
        state = (state << 1) & mask
        if fb:
            state ^= poly
    return state


def _advance_table(width: int, poly: int) -> list[int]:
    """Lookup table, by 16-bit index, to advance the CRC register by 16 bits."""
    shift = width - 16
    t = [0] * 65536
    for b in range(16):
        v = 1 << b
        t[v] = _advance(v << shift, width, poly, 16)
        for p in range(1, v):
            t[v | p] = t[v] ^ t[p]
    return t


_T16: list[int] | None = None
_T32: list[int] | None = None
_REV16: list[int] | None = None


def _tables() -> None:
    global _T16, _T32, _REV16
    if _T16 is None:
        _T16 = _advance_table(16, 0x8005)
        _T32 = _advance_table(32, 0x04C11DB7)
        _REV16 = [int(f"{i:016b}"[::-1], 2) for i in range(65536)]


def crc16_keystream(size: int, seed: int, offset: int = 0) -> bytes:
    """CRC-16 cipher keystream of the 'RandSetValue DMAC' hardware. Each 512 B block is keyed by seed + block number."""
    _tables()
    T, R = cast(list[int], _T16), cast(list[int], _REV16)
    out = bytearray()
    c0, c1 = offset // 512, -(-(offset + size) // 512)
    for chunk in range(c0, c1):
        cs = (seed + chunk) & 0xFFFFFFFF
        st = T[0x1234 ^ R[cs & 0xFFFF]]
        st = T[st ^ R[cs >> 16]]
        for _ in range(16):
            r = R[st]
            ns, nr = st ^ 0xFFFF, r ^ 0xFFFF
            pat = (
                ((st << 4) & 0xFF00) | ((st >> 2) & 0xFF),
                ((nr << 10) & 0xF000) | ((st >> 3) & 0xFFF),
                ((r << 4) & 0xFFF0) | ((ns >> 8) & 0xF),
                ((st << 3) & 0xFFF0) | ((r >> 2) & 0xF),
                r,
                ((ns << 8) | (st >> 8)) & 0xFFFF,
                ((r << 4) & 0xF000) | (ns & 0xFFF),
                st,
                ((r << 1) & 0xFFF0) | ((st >> 11) & 0xF),
                nr,
                ((st << 8) | (st >> 8)) & 0xFFFF,
                ((r << 8) | (r >> 8)) & 0xFFFF,
                ns,
                r,
                ((st << 2) & 0xFFF0) | ((r >> 1) & 0xF),
                st,
            )
            out += struct.pack("<16H", *pat)
            for v in pat:
                st = T[st ^ R[v]]
    skip = offset % 512
    return bytes(out[skip:skip + size])


def xor(a: bytes, b: bytes) -> bytes:
    assert len(a) == len(b)
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")


def crc16_cipher(data: bytes, seed: int, offset: int = 0) -> bytes:
    return xor(bytes(data), crc16_keystream(len(data), seed, offset))


@functools.cache
def xor0561_stream() -> bytes:
    """XOR-0561 stream, loaded on first use."""
    stream = open(config.xor0561_path(), "rb").read()
    assert len(stream) == 16384, len(stream)
    return stream


def xor0561(data: bytes) -> bytes:
    """XOR data with the fixed 16 KiB stream of the NAND scrambler and the FW obfuscation."""
    stream = xor0561_stream()
    k = stream * (len(data) // 16384) + stream[: len(data) % 16384]
    return xor(bytes(data), k)


def crc32_phison(data: bytes, seed: int) -> int:
    """Phison hardware checksum over 32-bit LE words. CRC-32 register with poly 0x04C11DB7, no reflection."""
    _tables()
    T = cast(list[int], _T32)
    assert len(data) % 4 == 0
    st = seed
    for o in range(0, len(data), 4):
        st ^= int.from_bytes(data[o:o + 4], "little")
        st = ((st << 16) & 0xFFFFFFFF) ^ T[st >> 16]
        st = ((st << 16) & 0xFFFFFFFF) ^ T[st >> 16]
    return st


def section_ok(code: bytes) -> bool:
    """A section ends with 8 B: [4 B pad][4 B CRC-32 of the data without the last 8 B]."""
    return crc32_phison(code[:-8], SECTION_SEED) == int.from_bytes(code[-4:], "little")


HDR = struct.Struct(">2s H s s s L H B L H s 2s B 4x s 2x B L 17x B 43x 3s 21x L 378x 7s H")
SEED_HDR = struct.Struct(f"<{4 * SECTION_COUNT}L 896x")
KEY_SIZE = 15360
SEED_SIZE = SEED_HDR.size + KEY_SIZE  # 16384
SIG_SIZE = 3072
SIG_SIZE_IN_HEADER = 1536


class FirmwareHeader(TypedDict):
    version: str
    burner_size: int
    burner_sum: int
    install: int
    normal_size: int
    normal_sum: int
    fw_type: int
    has_sig: bool
    normal_off: int
    eng: bool
    rdt: bytes
    size: int
    date: str


class Section(TypedDict):
    burner_addr: int
    normal_addr: int
    size: int


SectionAddress: TypeAlias = Literal["burner_addr", "normal_addr"]


def parse_header(d: bytes) -> FirmwareHeader:
    (magic, ctrl, brand, flash, r1, bsize, bsum, inst, nsize, nsum, r2, dash, fwtype, r3,
     has_sig, noff, eng, rdt, size, date, end) = HDR.unpack(d[:HDR.size])
    assert (
        magic == b"PS"
        and ctrl == 3111
        and dash == b"SB"
        and end == 0x55AA
    ), "bad firmware header"
    return dict(version="SBF" + (brand + flash + r1 + r2 + r3).decode(), burner_size=bsize,
                burner_sum=bsum, install=inst, normal_size=nsize, normal_sum=nsum, fw_type=fwtype,
                has_sig=has_sig == 0x33, normal_off=noff, eng=eng == 0x33, rdt=rdt, size=size,
                date=date.hex())


def parse_seed(blob: bytes) -> tuple[list[Section | None], int]:
    v = SEED_HDR.unpack(blob[:SEED_HDR.size])
    key = blob[SEED_HDR.size:SEED_SIZE]
    secs: list[Section | None] = []
    for i in range(SECTION_COUNT):
        baddr, bsz = v[2 * i], v[2 * i + 1]
        naddr, nsz = v[16 + 2 * i], v[16 + 2 * i + 1]
        assert bsz == nsz, (i, bsz, nsz)
        secs.append(dict(burner_addr=baddr, normal_addr=naddr, size=nsz) if nsz else None)
    seed = 0
    for o in range(0, KEY_SIZE - 3, 516):
        seed ^= int.from_bytes(key[o:o + 4], "little")
    return secs, seed


def _split(secs: list[Section | None], code: bytes) -> list[bytes | None]:
    out: list[bytes | None]
    out, o = [], 0
    for s in secs:
        if not s:
            out.append(None)
            continue
        out.append(code[o:o + s["size"]])
        o += s["size"]
    assert o == len(code), ("section sizes do not match code length", o, len(code))
    return out


def decrypt_burner(blob: bytes) -> tuple[list[Section | None], list[bytes | None]]:
    secs, seed = parse_seed(blob)
    enc = blob[SEED_SIZE:]
    before = sum(s["size"] for s in secs[:SRAM_SECTION] if s)
    sram = secs[SRAM_SECTION]["size"] if secs[SRAM_SECTION] else 0
    after_off = before + sram
    after = sum(s["size"] for s in secs[SRAM_SECTION + 1:] if s)
    code = (crc16_cipher(enc[:before], seed)
            + bytes(x ^ 0xFF for x in enc[before:after_off])
            + crc16_cipher(enc[after_off:after_off + after], seed, after_off))
    return secs, _split(secs, code)


def decrypt_normal(blob: bytes) -> tuple[list[Section | None], list[bytes | None], bool]:
    secs, seed = parse_seed(blob)
    code = crc16_cipher(blob[SEED_SIZE:], seed)
    parts = _split(secs, code)
    if all(section_ok(p) for p in parts if p):
        return secs, parts, False
    parts = _split(secs, xor0561(code))
    return secs, parts, True


def parse_firmware(d: bytes) -> tuple[FirmwareHeader, bytes, bytes]:
    h = parse_header(d)
    b_end = HDR.size + h["burner_size"]
    n_off = b_end + (SIG_SIZE if h["has_sig"] else 0)
    assert h["size"] == b_end + h["normal_size"] + (SIG_SIZE_IN_HEADER if h["has_sig"] else 0)
    burner = d[HDR.size:b_end]
    normal = d[n_off:n_off + h["normal_size"]]
    assert sum(burner) & 0xFFFF == h["burner_sum"], "burner checksum"
    assert sum(normal) & 0xFFFF == h["normal_sum"], "normal checksum"
    return h, burner, normal


if __name__ == "__main__":
    op = sys.argv[1] if len(sys.argv) > 1 else ""
    if op not in ("info", "unpack") or len(sys.argv) != (3 if op == "info" else 4):
        sys.exit(__doc__)
    data = open(sys.argv[2], "rb").read()
    h, burner, normal = parse_firmware(data)
    print(h)
    bsecs, bparts = decrypt_burner(burner)
    for i, (s, p) in enumerate(zip(bsecs, bparts)):
        if s:
            print(f"burner[{i}] addr=0x{s['burner_addr']:08x} size=0x{s['size']:x} crc_ok={section_ok(cast(bytes, p))}")
    nsecs, nparts, x0561 = decrypt_normal(normal)
    print("normal xor0561:", x0561)
    for i, (s, p) in enumerate(zip(nsecs, nparts)):
        if s:
            print(f"normal[{i}] addr=0x{s['normal_addr']:08x} size=0x{s['size']:x} crc_ok={section_ok(cast(bytes, p))}")
    if op == "unpack":
        out = sys.argv[3]
        os.makedirs(out, exist_ok=True)
        firmwares: list[tuple[str, list[Section | None], list[bytes | None], SectionAddress]] = [
            ("burner", bsecs, bparts, "burner_addr"),
            ("normal", nsecs, nparts, "normal_addr"),
        ]
        for kind, secs, parts, key in firmwares:
            for i, (s, p) in enumerate(zip(secs, parts)):
                if s:
                    open(os.path.join(out, f"{kind}{i}_{s[key]:08x}.bin"), "wb").write(cast(bytes, p))

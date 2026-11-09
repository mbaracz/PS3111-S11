#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import os
import random
import sys
import tempfile
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s11fw  # noqa: E402


def crc32_bitwise(data: bytes, seed: int) -> int:
    """crc32_phison() from its definition, one bit at a time."""
    st = seed
    for o in range(0, len(data), 4):
        st ^= int.from_bytes(data[o:o + 4], "little")
        for _ in range(32):
            st = (st << 1 ^ 0x04C11DB7 if st & 0x80000000 else st << 1) & 0xFFFFFFFF
    return st


def selftest() -> None:
    # Values pinned from this code. It decrypts the real burner sections and their CRCs match.
    data = bytes(range(256)) * 4
    assert s11fw.crc32_phison(data, s11fw.SECTION_SEED) == 0x56D7806A
    assert s11fw.crc32_phison(data, 0x31113111) == 0x623287ED
    assert s11fw.crc16_cipher(bytes(16), s11fw.SECTION_SEED).hex() == "9fa74f9395e5e6d3593e9a8383e57c9a"
    # a seed with bit 31 set, as unlock() can pass, at an offset in the upper half of a block
    assert s11fw.crc16_keystream(16, 0xDEADBEEF, 1000).hex() == "e28847eeee881147c8111d77471188e2"
    ks = s11fw.crc16_keystream(1536, 0x31113111, 700)
    assert hashlib.sha256(ks).hexdigest() == "5e8c8f761d46e0ee94129fe50ebce79c8b53c58e7bf6f01c391c717059c7f207"

    rng = random.Random(3111)
    for n in (0, 4, 1020):
        for seed in (0, s11fw.SECTION_SEED, 0xFFFFFFFF):
            chunk = rng.randbytes(n)
            assert s11fw.crc32_phison(chunk, seed) == crc32_bitwise(chunk, seed), (n, seed)
    section = data + bytes(4) + crc32_bitwise(data, s11fw.SECTION_SEED).to_bytes(4, "little")
    assert s11fw.section_ok(section)
    assert not s11fw.section_ok(section[:-1] + bytes([section[-1] ^ 1]))

    ks = s11fw.crc16_keystream(1024, 0xDEADBEEF)
    assert s11fw.crc16_keystream(100, 0xDEADBEEF, 700) == ks[700:800], "keystream offset"
    assert s11fw.crc16_cipher(s11fw.crc16_cipher(b"abc" * 100, 7), 7) == b"abc" * 100

    stream = random.Random(561).randbytes(16384)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "xor0561.bin")
        open(path, "wb").write(stream)
        with mock.patch.dict(os.environ, S11_XOR0561=path):
            assert s11fw.xor0561_stream() == stream
            assert s11fw.xor0561(bytes(40000)) == (stream * 3)[:40000]
            assert s11fw.xor0561(stream) == bytes(16384)
            open(path, "wb").write(stream[:100])
            assert s11fw.xor0561_stream() == stream  # loaded once: a later change to the file is not seen
            s11fw.xor0561_stream.cache_clear()
            for _ in range(2):  # a stream of the wrong size is never cached
                try:
                    s11fw.xor0561_stream()
                except AssertionError as e:
                    assert str(e) == "100", e
                else:
                    raise AssertionError("a 100 B stream was accepted")
    print("selftest OK")


if __name__ == "__main__":
    selftest()

#!/usr/bin/env python3
"""
carve.py: count file-header signature hits per type in an image.
The counts are an upper bound on what carving can recover.

    python3 -I analysis/files/carve.py <image>
"""

from __future__ import annotations

import sys, re
from collections import Counter

sigs = [
    (b"\xff\xd8\xff\xe0", "jpg-jfif"),
    (b"\xff\xd8\xff\xe1", "jpg-exif"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip/office/docx"),
    (b"GIF89a", "gif"),
    (b"ID3", "mp3"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07\x00", "rar"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole/doc/xls"),
    (b"SQLite format 3\x00", "sqlite"),
    (b"\x25\x21PS", "ps"),
    (b"\x00\x00\x00\x18ftyp", "mp4"),
    (b"\x00\x00\x00\x20ftyp", "mp4"),
]

pat = re.compile(b"|".join(re.escape(s) for s, _ in sigs))
name = {s: n for s, n in sigs}
if len(sys.argv) != 2:
    sys.exit(__doc__)
f = open(sys.argv[1], "rb")
CH = 32 << 20
cnt: Counter[str] = Counter()
prev = b""

while True:
    buf = f.read(CH)
    if not buf:
        break
    data = prev + buf
    for m in pat.finditer(data):
        if m.end() > len(prev):  # a match ending inside prev was counted with the previous chunk
            cnt[name[m.group()]] += 1
    prev = data[-32:]

print("signature hits:", sum(cnt.values()))

for n, c in cnt.most_common():
    print(f"  {n:16s} {c}")

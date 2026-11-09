#!/usr/bin/env python3
"""
prep_gate.py: list frames where recover-u24.img differs from the reference, with the blake2b-16 hash of the reference frame.
Flag:
  1  0x78 fill, never read
  2  zeros, no copy found
  3  other data, a wrong version

Input: reference image (S11_REFERENCE), <S11_OUTPUT>/recover-u24.img.
Output: <S11_OUTPUT>/re/failing-frames.bin of (fi u32, flag u8, hash16) records, and failing-frames.bin.id.

The .id names the reference like ref-hash.bin.id. It is written last, so an unfinished file has none.

    python3 -I analysis/raw-scan/prep_gate.py
"""

from __future__ import annotations

import os, struct, hashlib, sys

sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from cand3_analyze import ref_id

OUT = config.output_path()
IMGR = os.path.join(OUT, "recover-u24.img")
OUTF = os.path.join(OUT, "re", "failing-frames.bin")
OUTF_ID = OUTF + ".id"
FR = 4096
TOTAL = config.total_sectors() * 512
NFR = (TOTAL + FR - 1) // FR
CH = 1 << 26  # 64 MiB
P78 = b"\x78" * FR
REC = struct.Struct("<IB16s")


def main() -> None:
    IMG1 = config.reference_path()
    os.makedirs(os.path.dirname(OUTF), exist_ok=True)
    f1 = open(IMG1, "rb")
    fr = open(IMGR, "rb")
    rid = ref_id(IMG1)
    if os.path.exists(OUTF_ID):
        os.remove(OUTF_ID)
    out = open(OUTF, "wb")
    fi = 0
    nfail = 0
    nhole = 0
    nzero = 0
    nwrong = 0
    while True:
        b1 = f1.read(CH)
        br = fr.read(CH)
        if not b1:
            break
        n = min(len(b1), len(br))
        for o in range(0, n - FR + 1, FR):
            s1 = b1[o : o + FR]
            sr = br[o : o + FR]
            if s1 != sr:
                flag = 1 if sr == P78 else (2 if sr == bytes(FR) else 3)
                out.write(REC.pack(fi, flag, hashlib.blake2b(s1, digest_size=16).digest()))
                nfail += 1
                if flag == 1:
                    nhole += 1
                elif flag == 2:
                    nzero += 1
                else:
                    nwrong += 1
            fi += 1
        if fi % (CH // FR * 4) == 0:
            print(f"  fi={fi}/{NFR} ({100 * fi // NFR}%) fail={nfail}", flush=True)
    # fsync before the id is written, so a crash cannot leave the id beside a cut file
    out.flush()
    os.fsync(out.fileno())
    out.close()
    with open(OUTF_ID, "w") as f:
        f.write(rid)
    print(f"frames: total~{fi} fail={nfail} ({100 * nfail / max(fi, 1):.2f}%)", flush=True)
    print(f"  0x78-hole(flag1)={nhole}  zeros(flag2)={nzero}  wrong-real(flag3)={nwrong}", flush=True)
    print("->", OUTF, flush=True)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

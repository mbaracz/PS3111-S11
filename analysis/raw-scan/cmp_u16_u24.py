#!/usr/bin/env python3
"""
cmp_u16_u24.py: compare recover-logical (u16) and recover-u24 with the reference, frame by frame.

Input: reference image (S11_REFERENCE), <S11_OUTPUT>/recover-logical.img, <S11_OUTPUT>/recover-u24.img.

    python3 -I analysis/raw-scan/cmp_u16_u24.py
"""

from __future__ import annotations

import os, sys, time
sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import config

OUT = config.output_path()
U16 = os.path.join(OUT, "recover-logical.img")
U24 = os.path.join(OUT, "recover-u24.img")
FR = 4096
Z = bytes(FR)
CH = 64 << 20


def main() -> None:
    REF = config.reference_path()
    ref = open(REF, "rb")
    a = open(U16, "rb")
    b = open(U24, "rb")
    data = ok16 = ok24 = both = only16 = only24 = 0
    t0 = time.time()
    done = 0
    while True:
        rb = ref.read(CH)
        ab = a.read(CH)
        bb = b.read(CH)
        n = min(len(rb), len(ab), len(bb))
        if n == 0:
            break
        for i in range(0, n - n % FR, FR):
            fr = rb[i : i + FR]
            if fr == Z:
                continue
            data += 1
            m16 = ab[i : i + FR] == fr
            m24 = bb[i : i + FR] == fr
            if m16:
                ok16 += 1
            if m24:
                ok24 += 1
            if m16 and m24:
                both += 1
            elif m16:
                only16 += 1
            elif m24:
                only24 += 1
        done += n
        if done % (8 << 30) < CH:
            print(f"  {done >> 30}/{os.path.getsize(REF) >> 30} GiB ({time.time() - t0:.0f}s)", flush=True)
    print(f"\n=== u16 vs u24 vs reference (reference data frames: {data}) ===")
    print(f"  u16 (recover-logical): {ok16} = {100 * ok16 / data:.3f}%")
    print(f"  u24 (recover-u24):     {ok24} = {100 * ok24 / data:.3f}%")
    print(f"  delta u24-u16:         {ok24 - ok16:+d} frames = {(ok24 - ok16) * FR / 2**20:+.1f} MiB = {100 * (ok24 - ok16) / data:+.3f} pts")
    print(f"  only u16 hit: {only16}   only u24 hit: {only24}   both: {both}")


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

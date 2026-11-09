#!/usr/bin/env python3
"""
full_diff.py: classify every 4 KiB frame of the reconstruction against the reference and count what was not recovered.

Input: <S11_OUTPUT>/recover-logical.img, reference image (S11_REFERENCE).

    python3 -I analysis/raw-scan/full_diff.py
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
REC = os.path.join(OUT, "recover-logical.img")
FRAME = 4096
CHUNK = 64 << 20  # must be a multiple of FRAME
Z = bytes(FRAME)


def main() -> None:
    REF = config.reference_path()
    size = os.path.getsize(REF)
    nfr = size // FRAME
    rec = open(REC, "rb")
    ref = open(REF, "rb")
    same = hole = wrong = refzero = 0
    both_empty = 0
    done = 0
    t0 = time.time()
    while True:
        a = rec.read(CHUNK)
        b = ref.read(CHUNK)
        n = min(len(a), len(b))
        if n == 0:
            break
        for i in range(0, n - n % FRAME, FRAME):
            fa = a[i : i + FRAME]
            fb = b[i : i + FRAME]
            if fa == fb:
                if fb == Z:
                    both_empty += 1
                else:
                    same += 1
            elif fa == Z:
                hole += 1
            elif fb == Z:
                refzero += 1  # stale data the reference trimmed
            else:
                wrong += 1
        done += n
        if done % (4 << 30) < CHUNK:
            print(f"  {done >> 30} GiB / {size >> 30} GiB  ({time.time() - t0:.0f}s)", flush=True)
    nonempty = same + hole + wrong  # frames with data in the reference
    print("\n=== Full comparison: reconstruction vs reference ===")
    print(f"4 KiB frames total:             {nfr}")
    print(f"reference empty (both empty):   {both_empty}")
    print(f"reference with data:            {nonempty}  ({nonempty * FRAME / 2**30:.1f} GiB)")
    print(f"  recovered correctly (== ref): {same}  ({100 * same / nonempty:.2f}%)  = {same * FRAME / 2**30:.1f} GiB")
    print(f"  not recovered, hole:          {hole}  ({100 * hole / nonempty:.2f}%)")
    print(f"  not recovered, wrong version: {wrong}  ({100 * wrong / nonempty:.2f}%)")
    print(f"  total not recovered:          {hole + wrong}  ({100 * (hole + wrong) / nonempty:.2f}%)  = {(hole + wrong) * FRAME / 2**30:.1f} GiB")
    print(f"reconstruction has data where reference is empty (stale/trim): {refzero}")


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

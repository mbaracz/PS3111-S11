#!/usr/bin/env python3
"""
hole_char.py: sort each reference data frame (fi = lba>>3) by what the full-scan checkpoint saw.
  recovered  m16m==1              the max-seq copy matches
  better     amatch==1 & m16m==0  another copy matches and an arbiter could pick it
  wrong      m16s>0 & amatch==0   copies seen but none matches
  hole       m16s==0              no copy seen, probably LDPC-locked 0x78

Input: reference image (S11_REFERENCE), <S11_OUTPUT>/ceiling-full-ckpt.pkl.

An incomplete checkpoint is refused. expected-blocks is required when the checkpoint has no total_blocks.
Passing the count it holds accepts a partial checkpoint.

    python3 -I analysis/raw-scan/hole_char.py [expected-blocks]
"""

from __future__ import annotations

import os, pickle, sys
sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import config

OUT = config.output_path()
CK = os.path.join(OUT, "ceiling-full-ckpt.pkl")
FRAME = 4096
Z = bytes(FRAME)


def main() -> None:
    REF = config.reference_path()
    st = pickle.load(open(CK, "rb"))
    done = len(st["done"])
    expected = int(sys.argv[1]) if len(sys.argv) > 1 else st.get("total_blocks")
    if expected is None:
        raise SystemExit("checkpoint has no total_blocks, give the expected block count as an argument")
    if done < expected:
        raise SystemExit(f"incomplete checkpoint: {done} of {expected} blocks")
    amatch = st["amatch"]
    m16s = st["m16s"]
    m16m = st["m16m"]
    N = len(amatch)
    f = open(REF, "rb")
    rec = hole = wrong = better = empty = 0
    fi = 0
    CH = 64 << 20
    while True:
        buf = f.read(CH)
        if not buf:
            break
        for i in range(0, len(buf) - len(buf) % FRAME, FRAME):
            if fi >= N:
                break
            nonempty = buf[i : i + FRAME] != Z
            if nonempty:
                if m16m[fi]:
                    rec += 1
                elif amatch[fi]:
                    better += 1
                elif m16s[fi]:
                    wrong += 1
                else:
                    hole += 1
            else:
                empty += 1
            fi += 1
    data = rec + better + wrong + hole
    print(f"checkpoint blocks: {done} of {expected}")
    print(f"reference data frames: {data}")
    print(f"  recovered (max-seq == reference):   {rec}  ({100 * rec / data:.2f}%)")
    print(f"  better-copy-existed (arbiter):      {better}  ({100 * better / data:.2f}%)")
    print(f"  wrong-version (seen, != reference): {wrong}  ({100 * wrong / data:.2f}%)")
    print(f"  hole (never seen, likely LDPC):     {hole}  ({100 * hole / data:.2f}%)")
    print(f"\narbiter headroom (better): {100 * better / data:.2f} pts")
    print(f"LDPC-locked reservoir (hole):  {100 * hole / data:.2f} pts = {hole * FRAME / 2**30:.1f} GiB")
    print(f"overwritten/lost (wrong):      {100 * wrong / data:.2f} pts = {wrong * FRAME / 2**30:.1f} GiB")


if __name__ == "__main__":
    if (
        sys.argv[2:]
        or (sys.argv[1:] and not sys.argv[1].isdecimal())
    ):
        sys.exit(__doc__)
    main()

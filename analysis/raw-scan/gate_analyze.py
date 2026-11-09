#!/usr/bin/env python3
"""
gate_analyze.py: count failing frames a better arbiter could recover.
For each failing frame it checks whether a readable candidate equals the reference and whether max-seq would pick it.
Skips seq 0x1122 (block summary pages, garbage LBAs) and empty slots (LBA 0 with a zero frame).
The method ceiling runs only when ref-hash.bin is complete and both .id files name the same reference.

Input:
  <S11_OUTPUT>/re/failing-frames.bin     records (fi, flag, reference hash)
  <S11_OUTPUT>/re/cand-scan.bin          records (lba, seq, phys, hash)
  <S11_OUTPUT>/re/ref-hash.bin and .id   ceiling only, from cand3_analyze.py
  <S11_OUTPUT>/re/failing-frames.bin.id  from prep_gate.py, which writes it last. Without it the run is refused

    python3 -I analysis/raw-scan/gate_analyze.py            # measurement
"""

from __future__ import annotations

import hashlib, os, struct, sys
sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import config

OUT = os.path.join(config.output_path(), "re")
FAIL = os.path.join(OUT, "failing-frames.bin")
FAIL_ID = FAIL + ".id"
CAND = os.path.join(OUT, "cand-scan.bin")
REFH = os.path.join(OUT, "ref-hash.bin")
REFH_ID = REFH + ".id"
H0 = hashlib.blake2b(bytes(4096), digest_size=16).digest()
FREC = struct.Struct("<IB16s")
CREC = struct.Struct("<IHI16s")
SUMMARY_SEQ = 0x1122


def ceiling_blocker() -> str | None:
    """Return why ref-hash.bin cannot serve failing-frames.bin, or None."""
    for path, tool in ((REFH, "cand3_analyze.py"), (REFH_ID, "cand3_analyze.py"), (FAIL_ID, "prep_gate.py")):
        if not os.path.exists(path):
            return f"{path} is missing, run {tool} first"
    rid = open(REFH_ID).read()
    if rid != open(FAIL_ID).read():
        return "ref-hash.bin and failing-frames.bin name different references, run cand3_analyze.py and prep_gate.py on one reference"
    size, need = os.path.getsize(REFH), 16 * (int(rid.rsplit(" ", 2)[1]) // 4096)  # the path in the id can hold spaces
    if size != need:
        return f"ref-hash.bin has {size} bytes and the reference needs {need}, run cand3_analyze.py to recompute it"
    return None


def data_frames() -> int:
    """Count the reference frames with data from their hashes in ref-hash.bin."""
    n = 0
    with open(REFH, "rb") as f:
        while b := f.read(16 << 16):
            n += sum(b[o : o + 16] != H0 for o in range(0, len(b), 16))
    return n


def read_candidates(
    fail: dict[int, tuple[int, bytes]],
) -> tuple[dict[int, list[tuple[int, bytes]]], int, int]:
    """Return the failing frames' candidates as {fi: [(seq, hash)]}, and the counts of records read and of summary records skipped."""
    cand: dict[int, list[tuple[int, bytes]]] = {}
    n = skipped = 0
    with open(CAND, "rb") as f:
        while True:
            b = f.read(CREC.size)
            if len(b) < CREC.size:
                break
            lba, seq, phys, h = CREC.unpack(b)
            n += 1
            if seq == SUMMARY_SEQ:
                skipped += 1
                continue
            if lba == 0 and h == H0:
                continue
            fi = lba // 8
            if fi in fail:
                cand.setdefault(fi, []).append((seq, h))
    return cand, n, skipped


def main() -> None:
    if sys.argv[1:]:
        sys.exit(__doc__)
    if not os.path.exists(FAIL_ID):
        sys.exit(f"{FAIL_ID} is missing, run prep_gate.py first")
    fail = {}
    with open(FAIL, "rb") as f:
        while True:
            b = f.read(FREC.size)
            if len(b) < FREC.size:
                break
            fi, flag, h = FREC.unpack(b)
            fail[fi] = (flag, h)
    print("failing frames:", len(fail), flush=True)
    cand, n, skipped = read_candidates(fail)
    print("log records:", n, " summary records skipped:", skipped, " failing fi with >=1 candidate:", len(cand), flush=True)
    rec_maxseq = rec_lowerseq = not_present = no_cand = 0
    hole_rec = wrong_rec = recoverable_data = 0
    for fi, (flag, h1) in fail.items():
        lst = cand.get(fi)
        if not lst:
            no_cand += 1
            continue
        hashes = [c[1] for c in lst]
        if h1 not in hashes:
            not_present += 1
            continue
        maxseq = max(c[0] for c in lst)
        seq_of_h1 = max(c[0] for c in lst if c[1] == h1)
        if seq_of_h1 >= maxseq:
            rec_maxseq += 1
        else:
            rec_lowerseq += 1
        if h1 != H0:
            recoverable_data += 1
        if flag == 3:
            wrong_rec += 1
        else:
            hole_rec += 1
    total = len(fail)
    recoverable = rec_maxseq + rec_lowerseq
    print("\n=== FAILING-FRAME GATE ===", flush=True)
    print(f"failing: {total}", flush=True)
    print(f"recoverable (a readable candidate == reference exists): {recoverable} ({100 * recoverable / total:.2f}% of failures)", flush=True)
    print(f"  of which a max-seq arbiter would catch: {rec_maxseq}  (why not now: u24 vs u16 / 0x78 in the scan / gap)", flush=True)
    print(f"  of which a version-aware arbiter is needed (reference has a lower seq): {rec_lowerseq}", flush=True)
    print(f"  of those, 'wrong version': {wrong_rec}, 'hole': {hole_rec}", flush=True)
    print(f"unrecoverable in-situ (no readable candidate == reference): {not_present + no_cand}", flush=True)
    print(f"  - fi seen but no candidate equals the reference: {not_present}", flush=True)
    print(f"  - fi with no readable candidate (0x78/erased/unscanned): {no_cand}", flush=True)
    why = ceiling_blocker()
    if why:
        print(f"\nmethod ceiling skipped: {why}", flush=True)
        return
    nd = data_frames()
    # failing frames empty in the reference are outside the denominator
    base = nd - sum(h != H0 for _, h in fail.values())
    print(f"\nestimated method ceiling: currently {100 * base / nd:.2f}% matching, "
          f"with a full arbiter +{100 * recoverable_data / nd:.2f} pts -> {100 * (base + recoverable_data) / nd:.2f}%", flush=True)


if __name__ == "__main__":
    main()

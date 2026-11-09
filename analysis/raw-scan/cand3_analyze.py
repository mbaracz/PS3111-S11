#!/usr/bin/env python3
"""
cand3_analyze.py: score arbiter keys on cand3-scan.bin.
A key scores a reference data frame when its winner matches the reference.
On a tie the later record wins, as in build_u24.

Keys:
  u16      seq
  u24      seq<<8 | mode                         (the recover-u24.img method)
  tuple+   (seq, page, CE, block, frame)
  tuple-   (seq, page, -CE, -block, -frame)
  tupleT   (seq, mode, page, CE, block, frame)

Ceiling: some candidate matches. Hole: no candidate. Empty slots (LBA 0 with a zero frame) are dropped.
u16 and u24 can differ from the real images. See the cand3_scan.py docstring.

Input: reference image (S11_REFERENCE), <S11_OUTPUT>/re/cand3-scan.bin.
Output: <S11_OUTPUT>/re/ref-hash.bin cache, valid while ref-hash.bin.id matches the reference path, size and mtime.

    python3 -I analysis/raw-scan/cand3_analyze.py            # measurement
"""

from __future__ import annotations

import os, sys, hashlib
import numpy as np
sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import config

OUT = config.output_path()
REF: str
REF = None  # type: ignore[assignment]  # reference image path, set by main()
LOG = os.path.join(OUT, "re", "cand3-scan.bin")
REFH = os.path.join(OUT, "re", "ref-hash.bin")
REFH_ID = REFH + ".id"
FR = 4096
REC = np.dtype([("lba", "<u4"), ("seq", "<u2"), ("mode", "u1"), ("ce", "u1"),
                ("blk", "<u2"), ("pg", "<u2"), ("fr", "u1"), ("h", "V16")])
assert REC.itemsize == 29
H0 = hashlib.blake2b(bytes(FR), digest_size=16).digest()


def ref_id(ref: str) -> str:
    st = os.stat(ref)
    return f"{os.path.realpath(ref)} {st.st_size} {st.st_mtime_ns}\n"


def ref_hashes() -> np.ndarray:
    rid = ref_id(REF)
    n = os.path.getsize(REF) // FR
    if (os.path.exists(REFH) and os.path.exists(REFH_ID) and open(REFH_ID).read() == rid
            and os.path.getsize(REFH) == 16 * n):
        return np.fromfile(REFH, dtype="V16")
    out = bytearray(16 * n)
    i = 0
    with open(REF, "rb") as f:
        while True:
            b = f.read(64 << 20)
            if not b:
                break
            for o in range(0, len(b) - len(b) % FR, FR):
                out[16 * i : 16 * i + 16] = hashlib.blake2b(b[o : o + FR], digest_size=16).digest()
                i += 1
            print(f"  reference: {i * FR >> 30} GiB", end="\r", flush=True)
    os.makedirs(os.path.dirname(REFH), exist_ok=True)
    # fsync before the swap so a crash cannot leave the new id beside a cut file
    with open(REFH + ".tmp", "wb") as f:
        f.write(out[: 16 * i])
        f.flush()
        os.fsync(f.fileno())
    if os.path.exists(REFH_ID):
        os.remove(REFH_ID)
    os.replace(REFH + ".tmp", REFH)
    with open(REFH_ID, "w") as f:
        f.write(rid)
    print()
    return np.frombuffer(bytes(out[: 16 * i]), dtype="V16")


def arbiter_keys(r: np.ndarray) -> dict[str, np.ndarray]:
    s = r["seq"].astype(np.uint64)
    t = r["mode"].astype(np.uint64)
    pg = r["pg"].astype(np.uint64)
    ce = r["ce"].astype(np.uint64)
    bl = r["blk"].astype(np.uint64)
    fr = r["fr"].astype(np.uint64)
    return {
        "u16": s,
        "u24": (s << 8) | t,
        "tuple+": (s << 40) | (pg << 24) | (ce << 20) | (bl << 4) | fr,
        "tuple-": (s << 40) | (pg << 24) | ((15 - ce) << 20) | ((4095 - bl) << 4) | (3 - fr),
        "tupleT": (s << 48) | (t << 40) | (pg << 24) | (ce << 20) | (bl << 4) | fr,
    }


def winners(fi: np.ndarray, key: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Pick one winner per fi and return aligned arrays (fi, winning record index). The max key wins and a tie goes to the later record."""
    idx = np.arange(len(fi), dtype=np.int64)
    o = np.lexsort((idx, key, fi))  # last in the fi group = winner
    f = fi[o]
    last = np.ones(len(f), bool)
    last[:-1] = f[1:] != f[:-1]
    return f[last], o[last]


def measure(r: np.ndarray, refh: np.ndarray) -> dict[str, int]:
    fi = (r["lba"] >> 3).astype(np.int64)
    # empty slot of a partly filled page, dropped as in recover.py and build_u24.py
    ok = (fi < len(refh)) & ~((r["lba"] == 0) & (r["h"] == np.void(H0)))
    r, fi = r[ok], fi[ok]
    data = refh != np.void(H0)
    nd = int(data.sum())
    hit = r["h"] == refh[fi]
    ceiling = np.zeros(len(refh), bool)
    ceiling[fi[hit]] = True
    seen = np.zeros(len(refh), bool)
    seen[fi] = True
    res = {
        "data_frames": nd,
        "ceiling": int((ceiling & data).sum()),
        "holes": int((data & ~seen).sum()),
    }
    for name, k in arbiter_keys(r).items():
        f, w = winners(fi, k)
        good = np.zeros(len(refh), bool)
        good[f] = hit[w]
        res[name] = int((good & data).sum())
    return res


def report(w: dict[str, int]) -> None:
    nd = w["data_frames"]
    print(f"reference data frames: {nd}")
    for k in ("ceiling", "u16", "u24", "tuple+", "tuple-", "tupleT", "holes"):
        print(f"  {k:8s} {w[k]:>10d}  {100 * w[k] / nd:7.3f} %")
    print(f"  tuple+ - u24: {w['tuple+'] - w['u24']:+d} frames, tuple- - u24: {w['tuple-'] - w['u24']:+d}")
    print("  candidate set of cand3_scan.py: u16 and u24 can differ from the recover.py and build_u24.py images, see its docstring")


def main() -> None:
    global REF
    if sys.argv[1:]:
        sys.exit(__doc__)
    REF = config.reference_path()
    r = np.fromfile(LOG, dtype=REC)
    print(f"candidates: {len(r)}")
    report(measure(r, ref_hashes()))


if __name__ == "__main__":
    main()

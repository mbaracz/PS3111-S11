#!/usr/bin/env python3
"""
ceiling_full.py: full burner scan. It measures the real recoverability ceiling and the u16 (seq@5) and u24 (meta[4:7]) arbiters.

Per frame (fi=lba>>3): amatch = some copy equals the reference (ceiling). u16, u24 = the highest-key copy equals it.
Checkpoints every CKPT blocks and at the end. After a power cycle, reload the burner. A re-run resumes from the checkpoint.
Reads only. The drive must be in burner mode.

Output: the checkpoint, in the configured output directory.

Exit:
  report printed = done
  rc=2 = transport hang or a reply without ATA registers, reload the burner and re-run
  rc=3 = stop signal or a block with no readable page, re-run
  rc=4 = finished with lost pages (the sum is kept across runs)

    python3-rawio -I recovery/raw-scan/ceiling_full.py [REFERENCE.img]   # or set S11_REFERENCE
"""
from __future__ import annotations

import os, sys, array, pickle
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blockscan
import checkpoint
import config
import pagemeta
import s11vuc as v

log = config.get_logger("ceiling-full")

TOTAL = config.total_sectors()
N = (TOTAL + 7) // 8  # number of 4 KiB frames
CKPT = 300


def main() -> int | None:
    stop = blockscan.stop_flag()
    img = open(config.reference_path(sys.argv[1] if len(sys.argv) > 1 else None), "rb")
    ckpt = os.path.join(config.output_dir(), "ceiling-full-ckpt.pkl")
    if os.path.exists(ckpt):
        st = pickle.load(open(ckpt, "rb"))
        done: set[tuple[int, int]] = st["done"]
        amatch: bytearray = st["amatch"]
        lost: int = st.get("lost_pages", 0)
        m16s: array.array[int] = st["m16s"]
        m16m: bytearray = st["m16m"]
        m24s: array.array[int] = st["m24s"]
        m24m: bytearray = st["m24m"]
        log.info("resume: %d blocks done", len(done))
    else:
        done = set()
        lost = 0
        amatch = bytearray(N)
        m16s = array.array("I", bytes(4 * N))
        m16m = bytearray(N)
        m24s = array.array("I", bytes(4 * N))
        m24m = bytearray(N)

    def save() -> None:
        checkpoint.write_atomic(ckpt, pickle.dumps({"done": scan.done, "amatch": amatch, "m16s": m16s, "m16m": m16m,
                                                    "m24s": m24s, "m24m": m24m, "lost_pages": scan.lost,
                                                    "total_blocks": si["ce_count"] * si["blocks_per_die"]}))

    with v.Drive() as d:
        si = blockscan.burner(d)
        scan = blockscan.Scan(done, lost)
        nseen = 0

        def on_page(ce: int, blk: int, pg: int, data: bytes, meta: bytes) -> None:
            nonlocal nseen
            seq = pagemeta.seq16(meta)
            if seq == 0 or pagemeta.is_summary(meta):
                return
            seq24 = pagemeta.key24(meta)
            for fr in range(4):
                lba = pagemeta.lba(meta, fr)
                if not (0 <= lba < TOTAL):
                    continue
                fi = lba >> 3
                frame = data[4096 * fr:4096 * fr + 4096]
                if lba == 0 and frame == bytes(4096):
                    continue  # empty slot of a partly filled page, dropped as in recover.py
                img.seek((lba & ~7) * 512)
                ref = img.read(4096)
                if ref == bytes(4096):
                    continue
                match = (frame == ref)
                nseen += 1
                if match:
                    amatch[fi] = 1
                if seq >= m16s[fi]:
                    m16s[fi] = seq
                    m16m[fi] = 1 if match else 0
                if seq24 >= m24s[fi]:
                    m24s[fi] = seq24
                    m24m[fi] = 1 if match else 0

        try:
            rc = blockscan.run(
                d,
                si,
                scan,
                on_page,
                save,
                stop,
                every=CKPT,
                status=lambda: f"frames {nseen}",
                log=log,
            )
        except Exception:
            save()  # an error outside the drive reads keeps the blocks done so far
            raise
    if rc:
        return rc
    log.info("done: blocks %d frames %d page read errors %d", len(scan.done), nseen, scan.page_errors)
    ndata = sum(1 for fi in range(N) if amatch[fi] or m16s[fi] or m24s[fi])
    ceiling = sum(amatch)
    ok16 = sum(m16m)
    ok24 = sum(m24m)
    base = ndata or 1
    print(f"full ceiling (reference-nonempty frames seen: {ndata})")
    print(f"  ceiling (a copy==reference exists): {ceiling} = {100*ceiling/base:.2f}%")
    print(f"  arbiter u16 (seq@5):                {ok16} = {100*ok16/base:.2f}%")
    print(f"  arbiter u24 (meta[4:7]):            {ok24} = {100*ok24/base:.2f}%")
    print(f"  potential of a better arbiter:      {100*(ceiling-ok16)/base:.2f} pts")
    return blockscan.lost_rc(scan, log)


if __name__ == "__main__":
    if (
        sys.argv[2:]
        or (sys.argv[1:] and not os.path.exists(sys.argv[1]))
    ):
        sys.exit(__doc__)
    sys.exit(main())

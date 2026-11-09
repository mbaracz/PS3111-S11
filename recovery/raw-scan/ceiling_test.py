#!/usr/bin/env python3
"""
ceiling_test.py: quick sample of the ceiling and of the u16 and u24 arbiters from the SATAFIRM state.

Reads every BLK_STEP-th block and PG_STEP-th page. All copies of each frame are compared with the reference.
ceiling = % of nonempty reference frames with a matching copy.
u16, u24 = % where the highest-key copy matches.
These are sample figures only. Order, tie rule and page 0 handling differ from the full scans. ceiling_full.py gives the verdict.
A reply without ATA registers ends the run without the report, as a hang does.

Reads only. The drive must be in SATAFIRM (jumper open, plaintext reads).

    python3-rawio -I recovery/raw-scan/ceiling_test.py [REFERENCE.img]   # or set S11_REFERENCE
"""
from __future__ import annotations

import os, sys
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import config
import pagemeta
import s11vuc as v

log = config.get_logger("ceiling-test")

TOTAL = config.total_sectors()
BLK_STEP = 7
PG_STEP = 4


def main() -> None:
    img = open(config.reference_path(sys.argv[1] if len(sys.argv) > 1 else None), "rb")
    best_any: dict[int, bool] = {}               # lba -> any copy == reference
    max_seq: dict[int, tuple[int, bool]] = {}    # lba -> (seq16, that copy == reference)
    max_seq24: dict[int, tuple[int, bool]] = {}  # lba -> (seq24=meta[4:7], that copy == reference)
    ncopy: dict[int, int] = {}                   # lba -> copies in the sample
    nframes = 0
    with v.Drive() as d:
        model, fw, _ = v.identity(d.identify())
        log.info("model %s %s", model, fw)
        if d.sysinfo()["vuc_mode"] != 3:
            d.unlock()
        si = d.sysinfo()
        log.info("vuc_mode %s", si["vuc_mode"])
        npages = si["pages_per_block"]
        for blk in range(0, si["blocks_per_die"], BLK_STEP):
            for ce in range(si["ce_count"]):
                try:
                    data0, meta0 = d.read_page(si, ce, blk, 0)
                except v.VucNoRegisters:
                    raise  # libata EH's reply after a hang: end the run as a hang does
                except v.VucError:
                    continue
                if meta0[:4] in pagemeta.SKIP_HDR4:
                    continue
                for pg in range(0, npages, PG_STEP):
                    try:
                        data, meta = (data0, meta0) if pg == 0 else d.read_page(si, ce, blk, pg)
                    except v.VucNoRegisters:
                        raise  # libata EH's reply after a hang: end the run as a hang does
                    except v.VucError:
                        continue
                    seq = pagemeta.seq16(meta)
                    if seq == 0 or pagemeta.is_summary(meta):
                        continue
                    seq24 = pagemeta.key24(meta)  # seq<<8 | meta[4], the meta[4] byte settles a seq tie
                    for fr in range(4):
                        lba = pagemeta.lba(meta, fr)
                        if not (0 <= lba < TOTAL):
                            continue
                        frame = data[4096 * fr:4096 * fr + 4096]
                        if lba == 0 and frame == bytes(4096):
                            continue  # empty slot of a partly filled page, dropped as in recover.py
                        lba &= ~7  # a copy counts under its 4 KiB frame, as in ceiling_full.py
                        img.seek(lba * 512)
                        ref = img.read(4096)
                        if ref == bytes(4096):
                            continue
                        match = (frame == ref)
                        nframes += 1
                        ncopy[lba] = ncopy.get(lba, 0) + 1
                        best_any[lba] = best_any.get(lba, False) or match
                        # a tie keeps the first copy read: with another sample and order, >= would not match the full scans either
                        if lba not in max_seq or seq > max_seq[lba][0]:
                            max_seq[lba] = (seq, match)
                        if lba not in max_seq24 or seq24 > max_seq24[lba][0]:
                            max_seq24[lba] = (seq24, match)
            if blk % 50 == 0:
                log.info("blk %d: sample lba %d, frames %d", blk, len(best_any), nframes)
                d.journal_sync()
    nlba = len(best_any)
    if not nlba:
        print("no lba sample")
        return
    ceiling = sum(1 for x in best_any.values() if x)
    ok16 = sum(1 for s, m in max_seq.values() if m)
    ok24 = sum(1 for s, m in max_seq24.values() if m)
    multi = [l for l in ncopy if ncopy[l] >= 2]
    nm = len(multi)
    ceiling_m = sum(1 for l in multi if best_any[l])
    ok16_m = sum(1 for l in multi if max_seq[l][1])
    ok24_m = sum(1 for l in multi if max_seq24[l][1])
    print(f"result (sample {nlba} unique LBA non-empty in reference)")
    print(f"  recoverable ceiling (a copy==reference exists): {ceiling} = {100*ceiling/nlba:.1f}%")
    print(f"  arbiter u16 (seq@5, first copy on a tie):       {ok16} = {100*ok16/nlba:.1f}%")
    print(f"  arbiter u24 (meta[4:7], first copy on a tie):   {ok24} = {100*ok24/nlba:.1f}%")
    print(f"  --- LBA with >=2 copies in the sample ({nm}) ---")
    if nm:
        print(f"  ceiling: {100*ceiling_m/nm:.1f}%   u16: {100*ok16_m/nm:.1f}%   u24: {100*ok24_m/nm:.1f}%")
    print("interpretation: ceiling - u16 here does not decide about ~71%, because the tie rule or the sample alone can open or close this gap.")
    print("                u24 > u16 -> on this sample the meta[4] byte settles a seq tie better than the first copy read.")
    print("                ceiling, u16 and u24 describe this sample only, ceiling_full.py measures the arbiters of recover.py and build_u24.py.")
    print("                verdict from ceiling_full.py: ceiling >> u16 -> soft ceiling (a better arbiter gets higher).")
    print("                verdict from ceiling_full.py: ceiling ~= u16 -> hard ceiling of this read path.")


if __name__ == "__main__":
    if (
        sys.argv[2:]
        or (sys.argv[1:] and not os.path.exists(sys.argv[1]))
    ):
        sys.exit(__doc__)
    main()

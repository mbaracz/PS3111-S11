#!/usr/bin/env python3
"""
capture_ftl_pslc.py: capture L2P pages from FTL-meta blocks in pSLC mode. TLC reads give the 0x78 sentinel.

Works in SATAFIRM or normal mode. In SATAFIRM unlock() alone does it, without DLMC. Reads only.
A page is L2P when enough of its words, raw or after xor0561, match the L2P cache in sram-wide.bin.
Input: sram-wide.bin, ftl-blocks.json or S11_FTL_BLOCKS, S11_XOR0561.
Output: ftl-pslc-ce{ce}-b{blk}-p{pg}.bin per L2P page, ftl-pslc-map.json with the coverage or read-error per page.
Outputs of an earlier run stop the run before the first drive command.
A hang, a lost device or a scan with no page read exits non-zero. The map is saved on every exit.

    python3-rawio -I recovery/l2p/capture_ftl_pslc.py
"""
from __future__ import annotations

import os, sys, json
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "raw-scan"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory
import checkpoint
import config
import sram_cache
import s11vuc as v
import s11fw

log = config.get_logger("ftl-pslc")
PHYS_FRAMES = config.phys_frames()  # upper bound of the 28-bit physical frame index
READ_ERR = "read-error"


def cache_values(out: str) -> set[int]:
    return sram_cache.cache_values(out, PHYS_FRAMES)


def save_json(path: str, obj: object) -> None:
    checkpoint.write_atomic(path, json.dumps(obj).encode())


def main() -> None:
    out = config.private_dir()
    v.refuse_existing(out, "ftl-pslc-ce*-b*-p*.bin", "ftl-pslc-map.json")
    vals = cache_values(out)
    log.info("cache L2P values: %d", len(vals))
    s11fw.xor0561_stream()  # fail here on a missing stream. The scan would report it as a lost device
    mp: dict[str, int | str] = {}
    mpath = os.path.join(out, "ftl-pslc-map.json")
    blocks = config.ftl_blocks()
    log.info("FTL-meta blocks: %d", len(blocks))
    with v.Drive() as d:
        log.info("model %s", v.identity(d.identify())[:2])
        if d.sysinfo()["vuc_mode"] != 3:
            d.unlock()
        si = d.sysinfo()
        log.info("vuc_mode %s", si["vuc_mode"])
        scan_pages = range(0, si["pages_per_block"], 8)
        saved = 0
        try:
            for ce, blk in blocks:
                hits_in_block = 0
                for pg in scan_pages:
                    try:
                        raw, meta = d.read_page(si, ce, blk, pg, pslc=True)
                    except v.VucNoRegisters:
                        raise  # libata EH ends a hang this way. Take the hang path
                    except v.VucError as e:
                        log.info("  read error ce%s b%s p%s: %s", ce, blk, pg, str(e)[:120])
                        mp[f"{ce}:{blk}:{pg}"] = READ_ERR
                        continue
                    verdict, hit = sram_cache.classify(raw, s11fw.xor0561, vals)
                    if verdict == "L2P-DATA":
                        with open(os.path.join(out, f"ftl-pslc-ce{ce}-b{blk}-p{pg}.bin"), "wb") as f:
                            f.write(raw[:16384])
                        mp[f"{ce}:{blk}:{pg}"] = hit
                        saved += 1
                        hits_in_block += 1
                if hits_in_block:
                    save_json(mpath, mp)
                    log.info("  ce%s b%s: L2P pages %d (total %d)", ce, blk, hits_in_block, saved)
        except (v.sgio.SgioError, OSError, v.VucNoRegisters) as e:  # hang, lost device or failed save. Per-page ATA errors stay in the page loop
            raise SystemExit(f"scan interrupted at ce{ce} b{blk}: {str(e)[:80]}")
        finally:  # save the map on any exit
            save_json(mpath, mp)
            log.info("saved L2P pages: %d", saved)
            errors = sum(x == READ_ERR for x in mp.values())
            log.info("pages with an ATA read error: %d", errors)
        # compare with pages scanned: 0x78 and erased pages leave no map entry
        if errors == len(blocks) * len(scan_pages):
            raise SystemExit(f"no page read: {errors} ATA read errors in {len(blocks)} blocks")
    print(mpath)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

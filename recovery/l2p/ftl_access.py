#!/usr/bin/env python3
"""
ftl_access.py: check whether FTL-meta blocks (header e8ffff1f/9283b669) read in pSLC or without ECC.

Default READ_FLASH returns the 0x78 sentinel for them. If pslc or no_ecc exposes L2P entries, the real L2P is readable.
It then checks every 16th page of a dense superblock against the reference image for the inversion pattern.

No NAND writes. DLMC (0x92) is off the s11vuc whitelist.
It goes only to a normal-mode drive listed in S11_MODELS.
SATAFIRM or burner at vuc_mode 2 gets unlock() alone, with the key from S11_VUC_KEYS.
Any other drive below vuc_mode 3 stops the run. Existing outputs stop the run.

Input: S11_REFERENCE (reference image), S11_FTL_TEST and S11_SUPERBLOCK (JSON [[ce,blk], ...]).
Output: ftl-access.json, ftl-access-dense.json, ftlx-*.bin. "complete" in ftl-access.json stays false until the last block.

A hang, a lost device or a dense scan with no page read exits non-zero.

    python3-rawio -I recovery/l2p/ftl_access.py
"""
from __future__ import annotations

import os, struct, sys, json, time
from typing import cast
SK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.dont_write_bytecode = True
sys.path.insert(0, SK + "/common")
sys.path.insert(0, SK + "/rig")
sys.path.insert(0, SK + "/raw-scan")
import checkpoint
import config
import pagemeta
import s11vuc as v
import s11fw
import rig_corsair as R

log = config.get_logger("ftl-access")
TOTAL = config.total_sectors()
PHYS_FRAMES = config.phys_frames()  # upper bound of the 28-bit physical frame index
# Instance-specific FTL-meta blocks (e8ffff1f). Override via S11_FTL_TEST.
FTL_TEST_EXAMPLE = [(0, 368), (0, 426), (0, 96), (1, 360), (2, 368), (2, 1254)]


def eng(d: v.Drive) -> None:
    hdr = s11fw.HDR.pack(b"PS", 3111, b"\0", b"\0", b"\0", 0, 0, 0, 0, 0, b"\0", b"SB",
                         1, b"\0", 0x00, 0, 0x33, b"\0\0\0", 0, b"\0" * 7, 0x55AA)
    d._ata("DLMC eng", 0x92, feature=0x07, lba=0, data_out=hdr)


def save_json(path: str, obj: object) -> None:
    checkpoint.write_atomic(path, json.dumps(obj, indent=0).encode())


def unlock_vuc(d: v.Drive, model: str) -> v.SysInfo:
    """Unlock the VUC and return SYSTEM_INFO.

    SATAFIRM and burner at vuc_mode 2 need unlock() alone. Anything else must pass require_normal() before DLMC.
    """
    si = d.sysinfo()
    if si["vuc_mode"] != 3:
        if si["vuc_mode"] != 2 or R.mode_of(model) not in ("satafirm", "burner"):
            R.require_normal(model)
            eng(d)
            time.sleep(1)
        d.unlock()
        si = d.sysinfo()
    return si


def form_stats(page: bytes) -> str:
    """L2P-like word count, printable share and head of a page."""
    w = struct.unpack("<4096I", page[:16384])
    l2p = sum(
        1
        for x in w
        if (x >> 28) in (0x6, 0x7, 0xE, 0xF) and 0 < (x & 0x0fffffff) < PHYS_FRAMES
    )
    pr = sum(32 <= b < 127 for b in page[:4096]) / 4096
    return f"L2P-like={l2p}/4096 printable={pr:.2f} head={page[:16].hex()}"


def classify(raw: bytes) -> str:
    """Short diagnosis of a raw read, with stats for the raw and the xor0561 form."""
    if raw[:64] == b"\x78" * 64:
        return "0x78-sentinel"
    # Test the raw data: an erased page XORed is the nonzero keystream.
    # Check the whole page since FTL-meta pages can start with a zero or 0xFF run.
    if raw == bytes(len(raw)) or raw == b"\xff" * len(raw):
        return f"erased({raw[0]:02x})"
    dec = s11fw.xor0561(raw[:16384])
    return f"raw {form_stats(raw)} xor0561 {form_stats(dec)}"


def main() -> None:
    out = config.private_dir()
    v.refuse_existing(out, "ftl-access.json", "ftl-access-dense.json", "ftlx-*.bin")
    ftl_test = config.pairs_from_env("S11_FTL_TEST", FTL_TEST_EXAMPLE)
    sb = config.superblock()
    with v.Drive() as d:
        model, fw, _ = v.identity(d.identify())
        log.info("model %s %s", model, fw)
        si = unlock_vuc(d, model)
        log.info("vuc_mode %s", si["vuc_mode"])

        log.info("FTL-meta: pslc/no_ecc")
        res: dict[str, bool | str] = {"complete": False}  # tells a cut scan from a finished one
        rpath = os.path.join(out, "ftl-access.json")
        try:
            for ce, blk in ftl_test:
                for pg in (0, 8, 64):
                    for pslc in (False, True):
                        for no_ecc in (False, True):
                            tag = f"ce{ce}-b{blk}-p{pg}-pslc{int(pslc)}-ecc{int(not no_ecc)}"
                            try:
                                raw, meta = d.read_page(si, ce, blk, pg, pslc=pslc, no_ecc=no_ecc)
                            except v.VucNoRegisters:
                                raise  # libata EH ends a hang this way. Treat like SgioError
                            except v.VucError as e:
                                res[tag] = f"ERR {e}"
                                continue
                            res[tag] = classify(raw)
                            if not cast(str, res[tag]).startswith(("0x78", "erased")):
                                with open(os.path.join(out, f"ftlx-{tag}.bin"), "wb") as f:
                                    f.write(struct.pack("<H", pg) + raw)
                            log.info("  %s: %s", tag, res[tag])
                save_json(rpath, res)  # in case the process dies without an exception
            res["complete"] = True
        finally:  # a hang raises SgioError through the page loop
            save_json(rpath, res)

        log.info("dense superblock (every 16th page)")
        img = open(config.reference_path(), "rb")
        dense: list[list[int]] = []
        dense_pages = range(0, si["pages_per_block"], 16)
        errors = 0
        dpath = os.path.join(out, "ftl-access-dense.json")  # capture_re.py owns dense-superblock.json in this directory
        try:
            for ce, blk in sb:
                for pg in dense_pages:
                    try:
                        data, meta = d.read_page(si, ce, blk, pg)
                    except v.VucNoRegisters:
                        raise  # libata EH ends a hang this way. Take the hang path
                    except v.VucError as e:
                        log.info("  read error ce%s b%s p%s: %s", ce, blk, pg, str(e)[:120])
                        errors += 1
                        continue
                    seq = pagemeta.seq16(meta)
                    if seq == 0:
                        continue
                    for fr in range(4):
                        lba = pagemeta.lba(meta, fr)
                        if not 0 < lba < TOTAL:
                            continue
                        img.seek((lba & ~7) * 512)
                        cur = img.read(4096) == data[4096 * fr:4096 * fr + 4096]
                        dense.append([ce, blk, pg, fr, lba, int(cur)])
                save_json(dpath, dense)
                log.info("  ce%s b%s: total entries %d", ce, blk, len(dense))
        except (v.sgio.SgioError, OSError, v.VucNoRegisters) as e:  # hang, lost device or failed save. Per-page ATA errors stay in the page loop
            raise SystemExit(f"dense interrupted at ce{ce} b{blk}: {str(e)[:80]}")
        finally:  # keep the entries read so far on any exit
            log.info("dense pages with an ATA read error: %d", errors)
            save_json(dpath, dense)
            log.info("dense superblock: %d entries, %d current", len(dense), sum(r[5] for r in dense))
        # compare with pages scanned: pages without a seq leave no entry either
        if errors == len(sb) * len(dense_pages):
            raise SystemExit(f"no dense page read: {errors} ATA read errors in {len(sb)} blocks")
    print(rpath)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

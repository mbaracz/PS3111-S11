#!/usr/bin/env python3
"""
capture_re.py: one-off data set for offline L2P reverse engineering.

- FTL-meta blocks have the page 0 header e8ffff1f or 9283b669. Their map goes to ftl-blocks.json.
  It is ftl-blocks.json.partial until page 0 of every block has been tried.
  ~64 pages of each go to ftl-raw-ce*-b*.bin as [u16 page][16384 B page], 0xEE for a failed read.
  A block with a failed page 0 goes to ftl-blocks-unread.json. A missing file means the page 0 pass did not finish.
- dense superblock: all pages of sample blocks as (ce,blk,pg,fr,lba,current) in dense-superblock.json.
- SRAM: 28 MiB from 0x60000000 in sram-wide.bin. More hangs the drive.

No NAND writes. Sends DLMC (0x92) outside the s11vuc whitelist.
Needs normal mode with the model listed in S11_MODELS. Existing outputs stop the run.

Input: reference image (S11_REFERENCE), optional S11_SUPERBLOCK.
Output: the configured output directory, owner-only.

    python3-rawio -I recovery/l2p/capture_re.py
"""
from __future__ import annotations

import os, struct, sys, json, time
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

log = config.get_logger("capture-re")
TOTAL = config.total_sectors()
FTL_SAMPLE = list(range(0, 32)) + list(range(32, 1536, 48))  # ~64 pages per block


def eng(d: v.Drive) -> None:
    hdr = s11fw.HDR.pack(b"PS", 3111, b"\0", b"\0", b"\0", 0, 0, 0, 0, 0, b"\0", b"SB",
                         1, b"\0", 0x00, 0, 0x33, b"\0\0\0", 0, b"\0" * 7, 0x55AA)
    d._ata("DLMC eng", 0x92, feature=0x07, lba=0, data_out=hdr)


def save_json(path: str, obj: object) -> None:
    checkpoint.write_atomic(path, json.dumps(obj).encode())


def main() -> None:
    out = config.private_dir()
    v.refuse_existing(out, "sram-wide.bin", "ftl-blocks.json*", "ftl-blocks-unread.json", "ftl-raw-ce*-b*.bin", "dense-superblock.json")
    img = open(config.reference_path(), "rb")
    sb = config.superblock()
    with v.Drive() as d:
        model, fw, _ = v.identity(d.identify())
        log.info("model %s %s", model, fw)
        R.require_normal(model)
        si = d.sysinfo()
        if si["vuc_mode"] != 3:
            eng(d)
            time.sleep(1)
            d.unlock()
            si = d.sysinfo()
        log.info("vuc_mode %s", si["vuc_mode"])
        # The 4 MiB chunk at 0x61C00000 hangs the drive. The exact limit is unknown.
        t = time.time()
        with open(os.path.join(out, "sram-wide.bin"), "xb") as f:
            base = 0x60000000
            got = 0
            while got < (28 << 20):
                try:
                    c = d.read_sram(base + got, min(4 << 20, (28 << 20) - got))
                except v.VucError:
                    log.info("SRAM stop at %s", hex(base + got))
                    break
                if not c:
                    break
                f.write(c)
                got += len(c)
        log.info("SRAM wide %d MiB %.1f s", got // 1048576, time.time() - t)
        # FTL-meta blocks by their page 0 header, then a sample of their pages (READ_FLASH already descrambles)
        ftl_blocks: list[tuple[int, int]] = []
        hdrs: dict[str, str] = {}
        unread: dict[str, str] = {}
        map_path = os.path.join(out, "ftl-blocks.json")
        unread_path = os.path.join(out, "ftl-blocks-unread.json")
        for ce in range(si["ce_count"]):
            for blk in range(si["blocks_per_die"]):
                try:
                    _, meta0 = d.read_page(si, ce, blk, 0)
                except v.VucError as e:
                    unread[f"{ce}:{blk}"] = str(e)[:120]
                    save_json(unread_path, unread)
                    continue
                h = bytes(meta0[:4])
                if h in pagemeta.SKIP_HDR4:
                    ftl_blocks.append((ce, blk))
                    hdrs[f"{ce}:{blk}"] = h.hex()
                    save_json(map_path + ".partial", hdrs)
        save_json(map_path + ".partial", hdrs)  # write the map even without hits
        save_json(unread_path, unread)
        os.replace(map_path + ".partial", map_path)
        log.info("FTL-meta blocks: %d %s", len(ftl_blocks), ftl_blocks[:12])
        log.info("blocks with unread page 0, absent from the map: %d, listed in %s", len(unread), unread_path)
        pages = max(si["pages_per_block"], 1)
        for ce, blk in ftl_blocks:
            with open(os.path.join(out, f"ftl-raw-ce{ce}-b{blk}.bin"), "wb") as f:
                for pg in [p for p in FTL_SAMPLE if p < pages]:
                    try:
                        raw, meta = d.read_page(si, ce, blk, pg)
                    except v.VucError:
                        raw = b"\xEE" * (si["sectors_per_page"] * 512)  # read-error marker. Zeros would look erased
                    f.write(struct.pack("<H", pg) + raw)  # page number prefix, the sample has gaps
            log.info("FTL raw ce%s b%s written", ce, blk)
        dense: list[list[int]] = []
        dense_path = os.path.join(out, "dense-superblock.json")
        try:
            for ce, blk in sb:
                for pg in range(si["pages_per_block"]):
                    try:
                        data, meta = d.read_page(si, ce, blk, pg)
                    except v.VucError:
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
                save_json(dense_path, dense)  # in case the process dies without an exception
        finally:  # a hang raises SgioError through the page loop
            save_json(dense_path, dense)
            log.info("dense superblock: %d entries, %d current", len(dense), sum(r[5] for r in dense))
    print(out)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

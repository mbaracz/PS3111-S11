#!/usr/bin/env python3
"""
collect_l2p.py: collect data for cracking the L2P packing.

Dumps the L2P region from SRAM. Collects the pairs (ce,blk,pg,fr) -> lba where a nonzero frame matches the reference.
The pair file is rewritten after each pair. A hang keeps what was collected.
No NAND writes. Sends DLMC (0x92) outside the s11vuc whitelist.
Needs normal mode with the model listed in S11_MODELS. Existing outputs stop the run.

Input: reference image (S11_REFERENCE).
Output: the configured output directory, owner-only. A shared S11_OUTPUT stops the run.

    python3-rawio -I recovery/l2p/collect_l2p.py
"""
from __future__ import annotations

import os, sys, json, time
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

log = config.get_logger("collect-l2p")
TOTAL = config.total_sectors()


def eng(d: v.Drive) -> None:
    hdr = s11fw.HDR.pack(b"PS", 3111, b"\0", b"\0", b"\0", 0, 0, 0, 0, 0, b"\0", b"SB",
                         1, b"\0", 0x00, 0, 0x33, b"\0\0\0", 0, b"\0" * 7, 0x55AA)
    d._ata("DLMC eng", 0x92, feature=0x07, lba=0, data_out=hdr)


def save_json(path: str, obj: object) -> None:
    checkpoint.write_atomic(path, json.dumps(obj).encode())


def main() -> None:
    out = config.private_dir()
    v.refuse_existing(out, "sram-l2p-full.bin", "l2p-controlled-pairs.json")
    img = open(config.reference_path(), "rb")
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
        t = time.time()
        with open(os.path.join(out, "sram-l2p-full.bin"), "xb") as f:
            base = 0x60000400
            got = 0
            while got < (28 << 20):
                try:
                    c = d.read_sram(base + got, min(4 << 20, (28 << 20) - got))
                except v.VucNoRegisters:
                    raise  # libata EH sends this after a hang
                except v.VucError:
                    log.info("SRAM truncated at %d", got)
                    break
                if not c:
                    break
                f.write(c)
                got += len(c)
        log.info("SRAM L2P %d MiB %.1f s", got // 1048576, time.time() - t)
        # controlled pairs: vary one dimension at a time
        pairs: list[dict[str, int]] = []
        pairs_path = os.path.join(out, "l2p-controlled-pairs.json")
        plans = [("blk", [(0, b, 0, f) for b in range(100, 1200, 1) for f in range(4)][:2000]),
                 ("pg", [(0, 400, p, f) for p in range(0, 1536, 1) for f in range(4)][:2000]),
                 ("ce", [(c, 400, 0, f) for c in range(si["ce_count"]) for f in range(4)])]
        for _, plan in plans:
            last_page = None
            for ce, blk, pg, fr in plan:
                if (ce, blk, pg) != last_page:
                    try:
                        data, meta = d.read_page(si, ce, blk, pg)
                    except v.VucNoRegisters:
                        raise  # libata EH sends this after a hang
                    except v.VucError:
                        last_page = None
                        continue
                    last_page, last = (ce, blk, pg), (data, meta)
                data, meta = last
                seq = pagemeta.seq16(meta)
                if seq == 0:
                    continue
                lba = pagemeta.lba(meta, fr)
                if not 0 < lba < TOTAL:
                    continue
                img.seek((lba & ~7) * 512)
                frame = data[4096 * fr:4096 * fr + 4096]
                # a zero frame matching a zero reference says nothing about which copy is current
                if any(frame) and img.read(4096) == frame:
                    pairs.append(dict(ce=ce, blk=blk, pg=pg, fr=fr, lba=lba))
                    save_json(pairs_path, pairs)
                if len(pairs) % 200 == 0 and pairs:
                    log.info("current pairs: %d", len(pairs))
        save_json(pairs_path, pairs)  # write the file even without pairs
        log.info("collected current pairs: %d", len(pairs))
    print(pairs_path)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

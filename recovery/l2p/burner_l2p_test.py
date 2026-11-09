#!/usr/bin/env python3
"""
burner_l2p_test.py: test in burner mode whether the real L2P is readable from NAND.

Needs burner mode from `s11vuc.py load-burner`, model SATABURN/BM. Reads only.
Stages:
- burner reads checked against the reference image
- FTL-meta pages, pslc off and on, checked for L2P
- pages 200 and 500 of blocks 300-899 checked for 3-word P2L records
Input: S11_REFERENCE and the FTL-meta block map, S11_FTL_BLOCKS or <output>/ftl-blocks.json from capture_re.py.
Output: burner-l2p-test.json plus dumps of promising pages.
The JSON is rewritten as it goes. "complete" turns true only at the end. ATA errors go to read_errors.
Outputs of an earlier run stop the run before the first drive command.

    python3-rawio -I recovery/l2p/burner_l2p_test.py
"""
from __future__ import annotations

import os, sys, struct, json
from typing import TypedDict
SK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.dont_write_bytecode = True
sys.path.insert(0, SK + "/common")
sys.path.insert(0, SK + "/raw-scan")
import checkpoint
import config
import pagemeta
import s11vuc as v

log = config.get_logger("burner-l2p")
TOTAL = config.total_sectors()
FRAMES = TOTAL // 8  # 4 KiB frames, the unit the L2P maps
PHYS_FRAMES = config.phys_frames()  # bound of the 28-bit physical frame index


class BurnerResult(TypedDict):
    complete: bool
    ftl_meta: dict[str, str]
    sanity: list[list[int]]
    records: dict[str, int]
    read_errors: list[str]


def l2p_like(dec: bytes) -> int:
    w = struct.unpack("<4096I", dec[:16384])
    return sum(
        1
        for x in w
        if (x >> 28) in (0x6, 0x7, 0xE, 0xF) and 0 < (x & 0x0fffffff) < PHYS_FRAMES
    )


def rec_like(dec: bytes) -> int:
    w = struct.unpack("<4096I", dec[:16384])
    return sum(1 for i in range(0, 4080, 3) if w[i] == w[i + 2] and 0 < w[i] < FRAMES)


def is_erased(raw: bytes) -> bool:
    """True for an all-0x00 or all-0xFF page. FTL-meta pages can start blank and carry content later."""
    return raw == bytes(len(raw)) or raw == b"\xff" * len(raw)


def read_checked(  # type: ignore[return]
    d: v.Drive,
    si: v.SysInfo,
    ce: int,
    blk: int,
    pg: int,
    res: BurnerResult,
    pslc: bool = False,
) -> tuple[bytes, bytes] | None:
    """(data, meta), or None on an ATA error. The error goes to res["read_errors"]."""
    try:
        return d.read_page(si, ce, blk, pg, pslc=pslc)
    except v.VucNoRegisters:
        raise  # libata EH sends this after a hang
    except v.VucError as e:
        tag = f"ce{ce}-b{blk}-p{pg}-pslc{int(pslc)}"
        log.info("  read error %s: %s", tag, str(e)[:120])
        if tag not in res["read_errors"]:  # the FTL-meta and record stages both read page 500 of an FTL block in 300..899
            res["read_errors"].append(tag)


def save_json(path: str, obj: object) -> None:
    checkpoint.write_atomic(path, json.dumps(obj, indent=0).encode())


def main() -> None:
    out = config.private_dir()
    v.refuse_existing(out, "burnerftl-*.bin", "burnerrec-*.bin", "burner-l2p-test.json")
    img = open(config.reference_path(), "rb")
    blocks = list(config.ftl_blocks())[:24]  # before any output exists, so a missing map blocks no later run
    # the file alone must tell a cut run from a finished one
    res: BurnerResult = {
        "complete": False,
        "ftl_meta": {},
        "sanity": [],
        "records": {},
        "read_errors": [],
    }
    rpath = os.path.join(out, "burner-l2p-test.json")
    with v.Drive() as d:
        model, fw, _ = v.identity(d.identify())
        log.info("model %s %s", model, fw)
        if "BURN" not in model.upper() and "BM" not in fw.upper():
            raise SystemExit(f"burner (SATABURN) required, got {model!r}/{fw!r}. "
                             f"Run s11vuc.py load-burner from ROM first.")
        if d.sysinfo()["vuc_mode"] != 3:
            d.unlock()
        si = d.sysinfo()
        log.info("vuc_mode %s ce %s", si["vuc_mode"], si["ce_count"])

        try:
            ok = 0
            for blk in range(100, 160):
                got = read_checked(d, si, 0, blk, 10, res)
                if got is None:
                    continue
                raw, meta = got
                if raw[:16] == pagemeta.FILL78 or is_erased(raw):
                    continue
                lba = struct.unpack_from("<I", meta, 0)[0]
                seq = pagemeta.seq16(meta)
                if not (0 < lba < TOTAL and lba % 8 == 0 and seq):
                    continue
                img.seek(lba * 512)
                match = img.read(4096) == raw[:4096]
                res["sanity"].append([blk, lba, int(match)])
                ok += match
                if len(res["sanity"]) >= 10:
                    break
            log.info("sanity burner-read vs reference: %d/%d", ok, len(res["sanity"]))
            save_json(rpath, res)

            for ce, blk in blocks:
                for pg in (0, 8, 64, 500):
                    for pslc in (False, True):
                        got = read_checked(d, si, ce, blk, pg, res, pslc)
                        if got is None:
                            continue
                        raw, meta = got
                        tag = f"ce{ce}-b{blk}-p{pg}-pslc{int(pslc)}"
                        if raw[:16] == pagemeta.FILL78:
                            res["ftl_meta"][tag] = "0x78"
                            continue
                        if is_erased(raw):
                            res["ftl_meta"][tag] = "erased"
                            continue
                        n = l2p_like(raw)
                        r = rec_like(raw)
                        res["ftl_meta"][tag] = f"L2P-like={n} rec={r} head={raw[:12].hex()}"
                        if n > 2000 or r > 800:
                            with open(os.path.join(out, f"burnerftl-{tag}.bin"), "wb") as f:
                                f.write(raw[:16384])
                            log.info("dumped %s: %s", tag, res["ftl_meta"][tag])
                save_json(rpath, res)  # in case the process dies without an exception
            log.info("FTL-meta pages examined: %d", len(res["ftl_meta"]))

            recpages = 0
            for blk in range(300, 900, 1):
                for ce in range(si["ce_count"]):
                    for pg in (200, 500):
                        got = read_checked(d, si, ce, blk, pg, res)
                        if got is None:
                            continue
                        raw, meta = got
                        if raw[:16] == pagemeta.FILL78 or is_erased(raw):
                            continue
                        r = rec_like(raw)
                        if r >= 800:
                            tag = f"ce{ce}-b{blk}-p{pg}"
                            with open(os.path.join(out, f"burnerrec-{tag}.bin"), "wb") as f:
                                f.write(raw[:16384])
                            res["records"][tag] = r
                            recpages += 1
                            break
                save_json(rpath, res)
            log.info("record pages (burner): %d", recpages)
            log.info("pages with an ATA read error: %d", len(res["read_errors"]))
            res["complete"] = True
        finally:  # a hang raises SgioError or VucNoRegisters through read_checked()
            save_json(rpath, res)
    print(rpath)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

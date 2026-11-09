#!/usr/bin/env python3
"""
l2p_normal.py: dump the L2P table from the FTL-meta blocks (e8ffff1f) through normal-mode firmware.

Normal mode: DOWNLOAD MICROCODE (0x92) sends an engineering header without a payload to unlock VUC.
Burner/ROM: switch to normal with WRITE_REGISTER 0x60, read, switch back to ROM.
The vendor firmware can write NAND meanwhile. Run it only deliberately.
DLMC and WRITE_REGISTER bypass the s11vuc whitelist. JUMP 0x0F, after its APKEY, also goes through the unchecked _ata.
Input: the FTL-meta block map, S11_FTL_BLOCKS or <output>/ftl-blocks.json from capture_re.py.
S11_MODELS must hold the normal-mode model, whole or its 16 sysfs characters.
Output: <output>/l2p-dump/ce{ce}-b{blk}-p{pg}-{pslc|tlc}.bin, owner-only, for analysis/l2p/l2p_nand_gtd.py.
Existing pages stop the run.
Exit: non-zero on an empty map, an unexpected model (SATAFIRM included), a failed unlock, SIGTERM/SIGHUP or no page stored.
If the ROM model is not confirmed at the end, power the drive off: the vendor firmware may still run.

    python3-rawio -I recovery/l2p/l2p_normal.py
"""
from __future__ import annotations

import os
import signal
import struct
import sys
import time
from collections.abc import Iterable

SK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.dont_write_bytecode = True
sys.path.insert(0, SK + "/common")
sys.path.insert(0, SK + "/rig")
import config
import s11vuc as v
import s11fw
import rig_corsair as R

log = config.get_logger("l2p-normal")
MODE_REG = 0x04000044
PAGES = (0, 1, 2, 5, 50, 200, 500, 1000)
# Return to ROM: up to ROM_JUMPS JUMPs, then ROM_WAIT_S after the last one for the ROM model to show.
# A guess. TODO: time one return to ROM and tune it.
ROM_JUMPS = 3
ROM_WAIT_S = 30
ROM_POLL_S = 3
_STOP: list[int] = []  # filled by SIGTERM or SIGHUP, checked between blocks


def eng_header() -> bytes:
    """512 B firmware header with only the engineering flag (0x33) set."""
    return s11fw.HDR.pack(b"PS", 3111, b"\0", b"\0", b"\0", 0, 0, 0, 0, 0, b"\0", b"SB",
                          1, b"\0", 0x00, 0, 0x33, b"\0\0\0", 0, b"\0" * 7, 0x55AA)


def dlmc_engineering(d: v.Drive) -> None:
    """Unlock VUC: DOWNLOAD MICROCODE mode 7 with the engineering header."""
    hdr = eng_header()
    assert len(hdr) == 512, len(hdr)
    d._ata("DLMC engineering (0x92 mode7)", 0x92, feature=0x07, lba=0, data_out=hdr)


def write_mode(d: v.Drive, val: int) -> None:
    d._ata("APKEY", v.CMD_STANDBY, **v.APKEY)
    d._ata(f"WRITE_REG mode=0x{val:02x}", v.CMD_WRITE, feature=0x60, lba=(1 << 8),
           data_out=struct.pack("<LB", MODE_REG, val))


def jump(d: v.Drive) -> None:
    d._ata("APKEY", v.CMD_STANDBY, **v.APKEY)
    d._ata("JUMP", v.CMD_WRITE, feature=0x0F, data_out=b"\0")
    time.sleep(2)


def read_ftl_meta(d: v.Drive, si: v.SysInfo, blocks: Iterable[tuple[int, int]], out: str) -> int:
    """Store the pages with content and return how many. Blank pages and the 0x78 fill do not count."""
    found = 0
    for ce, blk in blocks:
        if _STOP:
            break
        if ce >= si["ce_count"]:
            continue
        for pg in PAGES:
            for pslc in (True, False):
                try:
                    raw, meta = d.read_page(si, ce, blk, pg, pslc=pslc)
                except v.VucNoRegisters:
                    raise  # libata EH sends this after a hang
                except v.VucError:
                    continue
                if len(set(raw)) <= 2:
                    continue
                w = struct.unpack("<4096I", raw)
                adr = sum(1 for x in w if 0 < x < 2192 * 1536)
                tag = f"ce{ce}-b{blk}-p{pg}-{'pslc' if pslc else 'tlc'}"
                with open(os.path.join(out, f"{tag}.bin"), "wb") as f:
                    f.write(raw)
                found += 1
                log.info("  %s: adr-like %d/4096 head %s", tag, adr, raw[:16].hex())
                break
    log.info("FTL-meta pages dumped: %d", found)
    return found


def from_normal(blocks: Iterable[tuple[int, int]], out: str) -> int:
    """Normal mode: unlock VUC with the engineering header, read, return the number of pages stored."""
    with v.Drive() as d:
        log.info("model %s %s", *v.identity(d.identify())[:2])
        si = d.sysinfo()
        log.info("before: vuc_mode %s superblocks %s", si["vuc_mode"], si["superblock_count"])
        if si["vuc_mode"] != 3:
            log.info("DLMC -> engineering")
            dlmc_engineering(d)
            time.sleep(1)
            si = d.sysinfo()
            log.info("after DLMC: vuc_mode %s", si["vuc_mode"])
            if si["vuc_mode"] == 2:
                d.unlock()
                si = d.sysinfo()
                log.info("after unlock: vuc_mode %s", si["vuc_mode"])
        if si["vuc_mode"] != 3:
            raise SystemExit(f"unlock failed (vuc_mode {si['vuc_mode']})")
        found = read_ftl_meta(d, si, blocks, out)
        log.info("drive stays in normal mode, a power cycle restores the state.")
        return found


def to_rom() -> None:
    """Send mode=2 + JUMP until IDENTIFY reports the ROM model. A silent drive gets no new JUMP.

    Raises VucError if the ROM model does not show within ROM_WAIT_S of the last JUMP.
    """
    log.info("returning to ROM (mode=2 + JUMP)")
    jumps = 0
    deadline = time.monotonic() + ROM_WAIT_S
    try:
        while time.monotonic() < deadline:
            try:
                with v.Drive() as d:
                    model, fw = v.identity(d.identify())[:2]
                    log.info("identity: %s %s", model, fw)
                    if model == "PS3111":
                        return
                    if jumps < ROM_JUMPS:
                        jumps += 1
                        try:
                            write_mode(d, 0x02)
                            jump(d)
                        finally:  # a slow or failed send may still have jumped
                            deadline = time.monotonic() + ROM_WAIT_S
            # SafetyViolation and OSError: the device node or sysfs entry is gone while the drive re-enumerates.
            except (v.VucError, v.SafetyViolation, v.sgio.SgioError, OSError) as e:
                log.warning("return to ROM: %s", e)
            time.sleep(ROM_POLL_S)
        raise v.VucError(f"drive did not report the ROM model, {jumps} JUMP(s) sent")
    except BaseException:
        log.error("return to ROM not confirmed: power off the drive now, the vendor firmware may write NAND while it runs")
        raise


def from_burner(blocks: Iterable[tuple[int, int]], out: str) -> int:
    """Burner/ROM: switch to normal, read, and switch back to ROM on every exit path. Return the number of pages stored.

    Exits before any command unless S11_MODELS lists a normal-mode model of 16+ characters. target() needs it for the way back.
    """
    if not any(len(m) >= 16 for m in R.normal_models()):
        raise SystemExit("S11_MODELS must list the model the drive reports in normal mode, whole or its 16 sysfs characters, target() refuses the return to ROM otherwise")
    for sig in (signal.SIGTERM, signal.SIGHUP):
        # A raise inside Drive open or close could leave the lock held and block the return to ROM.
        signal.signal(sig, lambda *_: _STOP.append(1))
    d = v.Drive()  # outside the try: nothing is sent yet
    failed = None
    try:
        with d:
            log.info("switching burner/ROM -> normal (mode register write + JUMP)")
            write_mode(d, 0x00)
            jump(d)
        time.sleep(2)
        with v.Drive() as d:
            log.info("after switch: %s %s", *v.identity(d.identify())[:2])
            try:
                d.unlock()
                si = d.sysinfo()
                log.info("vuc_mode %s ce %s superblocks %s", si["vuc_mode"], si["ce_count"],
                         si.get("superblock_count"))
            except (v.VucError, v.sgio.SgioError) as e:
                log.error("unlock/sysinfo in normal: %s", e)  # to_rom() may raise its own error, so log the cause here
                failed = e
            else:
                found = read_ftl_meta(d, si, blocks, out)
    finally:
        to_rom()
    if failed:
        raise SystemExit(f"unlock/sysinfo failed in normal mode: {failed}: the drive is back in ROM, no page was read")
    if _STOP:
        raise SystemExit("stopped by a signal: the drive is back in ROM, the dump may be incomplete")
    return found


def main() -> None:
    out = config.private_dir("l2p-dump")
    v.refuse_existing(out, "*.bin")  # l2p_nand_gtd.py reads every .bin here
    blocks = config.ftl_blocks()
    if not blocks:  # don't start the vendor firmware for nothing
        raise SystemExit("the FTL-meta block map is empty, there is nothing to read and no command was sent")
    with v.Drive() as d:
        model = v.identity(d.identify())[0]
    log.info("start: %s", model)
    if R.mode_of(model) in ("burner", "rom"):
        found = from_burner(blocks, out)
    else:
        R.require_normal(model)
        found = from_normal(blocks, out)
    if not found:
        raise SystemExit(f"no page with content in {len(blocks)} FTL-meta block(s), nothing was dumped")
    print(out)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    main()

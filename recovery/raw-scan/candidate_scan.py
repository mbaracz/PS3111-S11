#!/usr/bin/env python3
"""
candidate_scan.py: a scan like recover.py. It logs every readable frame per LBA, winners and losers.

For the failing-frame gate: is the reference version of a failing frame readable on NAND?
Yes = a better arbiter recovers it, no = 0x78/lost.
26 B record: lba u32, seq u16, phys u32 (ce<<28|blk<<12|pg<<2|fr, pg overlaps the block bits), blake2b-16 hash.
Superseded by cand3_scan.py. Kept because run_candidate_scan.sh and the analysis gate read cand-scan.bin.

Reads only. The drive must be in burner mode. Resumable per block.

Output: the configured output directory, re/ subdirectory.

Exit:
  rc=0 = done
  rc=2 = transport hang or a reply without ATA registers, reload the burner and re-run run_candidate_scan.sh
  rc=3 = stop signal or a block with no readable page, re-run
  rc=4 = finished with lost pages (the sum is kept across runs)

    python3-rawio -I recovery/raw-scan/candidate_scan.py
"""
from __future__ import annotations

import os, sys, struct, json, hashlib
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blockscan
import checkpoint
import config
import pagemeta
import s11vuc as v

log = config.get_logger("cand-scan")

TOTAL_SECTORS = config.total_sectors()
REC = struct.Struct("<IHI16s")


def h16(b: bytes) -> bytes:
    return hashlib.blake2b(b, digest_size=16).digest()


def scan(d: v.Drive, si: v.SysInfo, stop: list[int]) -> int:
    """Log the frames of every data block into re/cand-scan.bin and return the exit code."""
    out = os.path.join(config.output_dir(), "re")
    os.makedirs(out, exist_ok=True)
    scan_log = os.path.join(out, "cand-scan.bin")
    state = os.path.join(out, "cand-scan-state.json")
    done: set[tuple[int, int]] = set()
    lost = 0
    size = os.path.getsize(scan_log) if os.path.exists(scan_log) else 0
    if os.path.exists(state):
        st = json.load(open(state))
        done = set(tuple(x) for x in st["done"])
        lost = st.get("lost_pages", 0)
        log.info("resume: %d blocks", len(done))
        if "log_off" in st:
            # records past the saved offset belong to blocks missing from `done`. Those blocks are scanned again
            if size < st["log_off"]:
                raise SystemExit(f"{scan_log} is shorter than its checkpoint ({size} < {st['log_off']} B)")
            if size > st["log_off"]:
                os.truncate(scan_log, st["log_off"])
    elif size:
        raise SystemExit(f"{scan_log} exists without {state}: move the old log away or restore its state file")
    logf = open(scan_log, "ab")
    scan = blockscan.Scan(done, lost)
    buf = bytearray()
    nrec = 0

    def save_state() -> None:
        logf.flush()
        os.fsync(logf.fileno())
        checkpoint.write_atomic(
            state,
            json.dumps(
                {"done": sorted(scan.done), "log_off": logf.tell(), "lost_pages": scan.lost},
            ).encode(),
        )

    def on_page(ce: int, blk: int, pg: int, data: bytes, meta: bytes) -> None:
        nonlocal nrec
        seq = pagemeta.seq16(meta)
        if seq == 0 or pagemeta.is_summary(meta):
            return
        for fr in range(4):
            lba = pagemeta.lba(meta, fr)
            if not 0 <= lba < TOTAL_SECTORS:
                continue
            phys = (ce << 28) | (blk << 12) | (pg << 2) | fr
            buf.extend(
                REC.pack(lba, seq, phys & 0xFFFFFFFF, h16(bytes(data[4096 * fr:4096 * fr + 4096]))),
            )
            nrec += 1

    def end_block(ce: int, blk: int, errors: int) -> None:
        logf.write(buf)  # a block's records go out whole, so a hang drops only the block in progress
        buf.clear()

    log.info("burner ok, npages %d ce %d blk/die %d", si["pages_per_block"], si["ce_count"], si["blocks_per_die"])
    rc = blockscan.run(
        d,
        si,
        scan,
        on_page,
        save_state,
        stop,
        end_block=end_block,
        status=lambda: f"records {nrec}",
        log=log,
    )
    rc = rc or blockscan.lost_rc(scan, log)
    if rc:
        return rc
    log.info("done: blocks %d records (this session) %d page read errors %d", len(scan.done), nrec, scan.page_errors)
    return 0


def main() -> int:
    stop = blockscan.stop_flag()
    # the device lock comes first: a second instance stops before it touches a running scan's state or log
    with v.Drive() as d:
        return scan(d, blockscan.burner(d), stop)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    sys.exit(main())

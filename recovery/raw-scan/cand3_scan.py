#!/usr/bin/env python3
"""
cand3_scan.py: full candidate scan in the burner, for offline measurement of the u16, u24 and tuple arbiters.

Logs every in-range frame of a data page. Builds no image. analysis/raw-scan/cand3_analyze.py matches the hashes.
29 B record (<IHBBHHB16s): lba u32, seq u16 (meta+5), mode u8 (meta[4]), ce u8, block u16, page u16, frame u8, blake2b-16 of the frame.
Per block the state counts 0x78 pages (p78), seq 0xFFFF pages (ffff), summary pages and VUC errors (vuc_err).
Unlike the image scans it skips 0x78 and seq 0xFFFF pages and keeps empty slots. A 0x78 page 0 skips only that page.

Reads only. The drive must be in burner mode. Resumable per block.

Exit:
  rc=0 = done
  rc=2 = transport hang or a reply without ATA registers, reload the burner and re-run run_cand3.sh
  rc=3 = stop signal or a block with no readable page, re-run
  rc=4 = finished with lost pages (the sum is kept across runs)

Output: the configured output directory, re/ subdirectory.

    python3-rawio -I recovery/raw-scan/cand3_scan.py
"""
from __future__ import annotations

import os, sys, struct, json, hashlib
from typing import Any, TypedDict
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blockscan
import checkpoint
import config
import pagemeta
import s11vuc as v

log = config.get_logger("cand3-scan")

TOTAL = config.total_sectors()
REC = struct.Struct("<IHBBHHB16s")
assert REC.size == 29


class BlockStats(TypedDict):
    p78: int
    seq0: int
    ffff: int
    summary: int
    lba_out: int
    vuc_err: int
    rec: int


def new_stats() -> BlockStats:
    return {"p78": 0, "seq0": 0, "ffff": 0, "summary": 0, "lba_out": 0, "vuc_err": 0, "rec": 0}


def main() -> int:
    stop = blockscan.stop_flag()
    # the device lock comes first: a second instance stops before it touches a running scan's state or log
    with v.Drive() as d:
        out = os.path.join(config.output_dir(), "re")
        os.makedirs(out, exist_ok=True)
        scan_log = os.path.join(out, "cand3-scan.bin")
        state = os.path.join(out, "cand3-scan-state.json")
        st: dict[str, Any] = (
            json.load(open(state))
            if os.path.exists(state)
            else {"done": [], "blocks": {}, "log_off": 0}
        )
        size = os.path.getsize(scan_log) if os.path.exists(scan_log) else 0
        if size and not os.path.exists(state):
            raise SystemExit(f"{scan_log} exists without {state}: move the old log away or restore its state file")
        if size < st["log_off"]:
            raise SystemExit(f"{scan_log} is shorter than its checkpoint ({size} < {st['log_off']} B)")
        # records past the saved offset belong to blocks missing from `done`. Those blocks are scanned again
        if size > st["log_off"]:
            os.truncate(scan_log, st["log_off"])
        logf = open(scan_log, "ab")
        si = blockscan.burner(d)
        scan = blockscan.Scan(set(map(tuple, st["done"])), st.get("lost_pages", 0))
        log.info("burner ok: ce %d blk %d pages %d, done %d",
                 si["ce_count"], si["blocks_per_die"], si["pages_per_block"], len(scan.done))
        bs, buf = new_stats(), bytearray()
        nrec = 0

        def save_state() -> None:
            logf.flush()
            os.fsync(logf.fileno())
            st["done"] = sorted(scan.done)
            st["log_off"] = logf.tell()
            st["lost_pages"] = scan.lost
            checkpoint.write_atomic(state, json.dumps(st).encode())

        def skip_block(ce: int, blk: int, data0: bytes, meta0: bytes) -> bool:
            if meta0[:4] not in pagemeta.SKIP_HDR4:
                return False  # unlike the image scans, a 0x78 page 0 skips only that page
            st["blocks"][f"{ce}:{blk}"] = {**new_stats(), "ftl": 1}
            return True

        def on_page(ce: int, blk: int, pg: int, data: bytes, meta: bytes) -> None:
            if meta[:16] == pagemeta.FILL78 or data[:16] == pagemeta.FILL78:
                bs["p78"] += 1
                return
            seq = pagemeta.seq16(meta)
            if seq == 0:
                bs["seq0"] += 1
                return
            if seq == 0xFFFF:
                bs["ffff"] += 1
                return
            if pagemeta.is_summary(meta):
                bs["summary"] += 1
                return
            mode = meta[4]
            for fr in range(4):
                lba = pagemeta.lba(meta, fr)
                if not 0 <= lba < TOTAL:
                    bs["lba_out"] += 1
                    continue
                h = hashlib.blake2b(data[4096 * fr:4096 * fr + 4096], digest_size=16).digest()
                buf.extend(REC.pack(lba, seq, mode, ce, blk, pg, fr, h))
                bs["rec"] += 1

        def end_block(ce: int, blk: int, errors: int) -> None:
            nonlocal bs, nrec
            logf.write(buf)  # a block's records go out whole, so a hang drops only the block in progress
            buf.clear()
            nrec += bs["rec"]
            st["blocks"][f"{ce}:{blk}"] = {**bs, "vuc_err": errors}
            bs = new_stats()

        rc = blockscan.run(
            d,
            si,
            scan,
            on_page,
            save_state,
            stop,
            skip_block=skip_block,
            end_block=end_block,
            status=lambda: f"session records {nrec}",
            log=log,
        )
    rc = rc or blockscan.lost_rc(scan, log)
    if rc:
        return rc
    log.info("done: blocks %d, session records %d, page read errors %d", len(scan.done), nrec, scan.page_errors)
    return 0


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    sys.exit(main())

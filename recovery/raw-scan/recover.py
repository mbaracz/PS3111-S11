#!/usr/bin/env python3
"""
recover.py: full recovery of the logical image from NAND through the burner.

Reads every page of every data block with READ_FLASH.
Each 4 KiB frame goes to its LBA from the copy with the highest block seq.
Reads only. The drive must be in burner mode (SATABURN SB).
VUC is unlocked when needed with the key from S11_VUC_KEYS.
Checkpoints every 20 blocks. The outputs are the image, the best-seq table and the state.
A start with only some of them stops. Move them away for a new scan.

Output: the configured output directory, owner-only.

Exit:
  image path printed = done
  rc=2 = transport hang or a reply without ATA registers, reload the burner and re-run
  rc=3 = stop signal or a block with no readable page, re-run to resume
  rc=4 = finished with lost pages (the sum is kept across runs)

    python3-rawio -I recovery/raw-scan/recover.py                      # start/resume
    python3-rawio -I recovery/raw-scan/recover.py validate [REF.img]   # compare image vs reference
"""

from __future__ import annotations

import array
import os
import sys
from collections.abc import Callable
from typing import TYPE_CHECKING, cast

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import blockscan
import checkpoint
import config
import pagemeta
import s11vuc as v

if TYPE_CHECKING:
    import logging

log = config.get_logger("recover")

TOTAL_SECTORS = config.total_sectors()
FRAME = 4096
FRAME_SECT = 8
NFRAMES = (TOTAL_SECTORS + FRAME_SECT - 1) // FRAME_SECT


def outputs() -> tuple[str, str, str]:
    """Paths of the image, the best-seq table and the state file."""
    out = config.output_dir()
    return cast(
        tuple[str, str, str],
        tuple(os.path.join(out, n) for n in ("recover-logical.img", "recover-bestseq.bin", "recover-state.json")),
    )


def scan_image(  # type: ignore[return]
    image: str,
    bestf: str,
    state: str,
    typecode: str,
    key_of: Callable[[bytes], int],
    log: logging.Logger = log,
) -> int | None:
    """Scan the burner into image, each frame from the copy with the highest key_of(meta). Return the exit code."""
    stop = blockscan.stop_flag()
    # the device lock comes first: a second instance stops before it reads a running scan's outputs
    with v.Drive() as d:
        best, done, lost = checkpoint.load(
            image,
            bestf,
            state,
            typecode,
            NFRAMES,
            TOTAL_SECTORS * 512,
        )
        if done:
            log.info("resume: %d blocks done", len(done))
        outf = open(image, "r+b")
        si = blockscan.burner(d)
        scan = blockscan.Scan(done, lost)
        written = 0

        def on_page(ce: int, blk: int, pg: int, data: bytes, meta: bytes) -> None:
            nonlocal written
            if pagemeta.seq16(meta) == 0 or pagemeta.is_summary(meta):
                return  # erased, unwritten or summary page: the LBA field is invalid (including a false 0)
            key = key_of(meta)
            for fr in range(4):
                lba = pagemeta.lba(meta, fr)
                if not 0 <= lba < TOTAL_SECTORS:  # LBA 0 (MBR) is valid when seq!=0
                    continue
                frame = data[FRAME * fr:FRAME * (fr + 1)]
                # an empty slot of a partly filled page (LBA 0, zero frame) would outbid the real frame 0
                # Known limit: a host-zeroed LBA 0 looks the same and loses.
                if lba == 0 and frame == bytes(FRAME):
                    continue
                fi = lba // FRAME_SECT
                # a tie keeps the last copy read, so a resume rewrites its frames
                if key >= best[fi]:
                    best[fi] = key
                    outf.seek(fi * FRAME_SECT * 512)
                    outf.write(frame)
                    written += 1

        rc = blockscan.run(
            d,
            si,
            scan,
            on_page,
            lambda: checkpoint.save(outf, bestf, state, best, scan.done, scan.lost),
            stop,
            status=lambda: f"frames written {written}",
            log=log,
        )
    rc = rc or blockscan.lost_rc(scan, log)
    if rc:
        return rc
    log.info("done: blocks %d, frames written %d, page read errors %d", len(scan.done), written, scan.page_errors)
    print(image)


def main() -> int | None:
    config.private_dir()
    return scan_image(*outputs(), "H", pagemeta.seq16)


def validate(ref_arg: str | None = None) -> None:
    """Compare the recovered image with the reference on the frames written (nonzero best-seq). Files only, no drive access."""
    base = config.reference_path(ref_arg)
    image, bestf, _ = outputs()
    best = array.array("H", open(bestf, "rb").read())
    a = open(image, "rb")
    b = open(base, "rb")
    cov = ok = bad = 0
    for fi in range(NFRAMES):
        if best[fi] == 0:
            continue
        cov += 1
        off = fi * FRAME_SECT * 512
        a.seek(off)
        b.seek(off)
        if a.read(FRAME) == b.read(FRAME):
            ok += 1
        else:
            bad += 1
    log.info("validation: covered frames %d (%.2f GiB) | match %d | mismatch %d | agreement %.3f%%",
             cov, cov * FRAME / 2**30, ok, bad, 100 * ok / max(cov, 1))
    print(f"{ok}/{cov} {100 * ok / max(cov, 1):.3f}%")


if __name__ == "__main__":
    if sys.argv[1:2] == ["validate"] and len(sys.argv) <= 3:
        validate(sys.argv[2] if len(sys.argv) > 2 else None)
    elif sys.argv[1:]:
        sys.exit(__doc__)
    else:
        sys.exit(main())

#!/usr/bin/env python3
"""
blockscan.py: block loop of the burner scans.

run() owns read errors, hangs, counts, checkpoints and stop signals. The scanner handles pages and saves outputs.
No NAND writes. Pages go through s11vuc.Drive.read_page().
burner() may unlock VUC. That changes only controller RAM state.
"""
from __future__ import annotations

import signal
import time
from collections.abc import Callable
from typing import TYPE_CHECKING

import config
import pagemeta
import s11vuc as v

if TYPE_CHECKING:
    import logging

LOG = config.get_logger("blockscan")


class Hang(Exception):
    """Raised when a read ends in a transport error (SgioError, OSError) or in libata EH's reply without ATA registers."""


class Scan:
    """Scan counts. Blocks done and lost pages carry across runs. Unread blocks and page read errors count this run only."""

    def __init__(self, done: set[tuple[int, int]], lost: int = 0) -> None:
        self.done = done
        self.lost = lost
        self.unread = 0
        self.page_errors = 0


def burner(d: v.Drive) -> v.SysInfo:
    """SYSINFO of the drive in burner mode, unlocked when needed. Exits on any other mode."""
    model, fw, _ = v.identity(d.identify())
    if "BURN" not in model.upper():
        raise SystemExit(f"not burner mode: {model} {fw}")
    if d.sysinfo()["vuc_mode"] != 3:
        d.unlock()
    return d.sysinfo()


def stop_flag() -> list[int]:
    """Make SIGTERM, SIGHUP and SIGINT fill the returned list. The scan then stops after the block in progress.

    A process killed between APKEY and its VUC can hang the burner. A signal the parent ignores, as under nohup, stays ignored.
    """
    stop: list[int] = []
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        if signal.getsignal(sig) != signal.SIG_IGN:
            signal.signal(sig, lambda *_: stop.append(1))
    return stop


def skip_ftl(ce: int, blk: int, data0: bytes, meta0: bytes) -> bool:
    """True for a non-data block: page 0 has an FTL or empty header, or reads as the 0x78 fill."""
    return meta0[:4] in pagemeta.SKIP_HDR4 or data0[:16] == pagemeta.FILL78


def run(
    d: v.Drive,
    si: v.SysInfo,
    scan: Scan,
    on_page: Callable[[int, int, int, bytes, bytes], None],
    save: Callable[[], None],
    stop: list[int],
    every: int = 20,
    skip_block: Callable[[int, int, bytes, bytes], bool] | None = skip_ftl,
    end_block: Callable[[int, int, int], None] | None = None,
    status: Callable[[], str] | None = None,
    log: logging.Logger = LOG,
) -> int | None:
    """Read the blocks missing from scan.done. Return None after a full pass, 2 after a hang, 3 after a stop or unread blocks.

    on_page(ce, blk, pg, data, meta) gets each readable page. skip_block(ce, blk, data0, meta0) marks a block done from its page 0.
    end_block(ce, blk, errors) runs after the pages of each unskipped block. status() adds the scanner's counts to the log lines.
    A plain VucError costs its page. A block with no readable page stays unread.
    A hang saves and ends the run. The block in progress stays out of scan.done. Any other exception ends the run unsaved.
    save() runs every `every` blocks, done or unread, and at a stop, a hang and the end. A journal sync follows each save.
    """
    npages, t0 = si["pages_per_block"], time.time()
    saved = len(scan.done)

    def checkpoint() -> None:
        nonlocal saved
        save()
        d.journal_sync()
        saved = len(scan.done) + scan.unread

    def counts() -> str:
        return f"blocks {len(scan.done)} | page read errors {scan.page_errors}" + (f" | {status()}" if status else "")

    def read(ce: int, blk: int, pg: int, counted: bool = True) -> tuple[bytes, bytes] | None:
        try:
            return d.read_page(si, ce, blk, pg)
        except v.VucNoRegisters as e:  # libata EH's reply after a hang
            raise Hang(e) from e
        except v.VucError:
            scan.page_errors += counted
            return None
        except (OSError, v.sgio.SgioError) as e:  # what Drive._ata journals and raises on a transport error
            raise Hang(e) from e

    for ce in range(si["ce_count"]):
        for blk in range(si["blocks_per_die"]):
            if stop:
                break
            if (ce, blk) in scan.done:
                continue
            try:
                # a page 0 error must not skip the block: it is read once more and only that read counts
                first = read(ce, blk, 0, counted=False) or read(ce, blk, 0)
                if first and skip_block and skip_block(ce, blk, *first):
                    scan.done.add((ce, blk))
                    continue
                errors = int(first is None)
                if first:
                    on_page(ce, blk, 0, *first)
                for pg in range(1, npages):
                    page = read(ce, blk, pg)
                    if page is None:
                        errors += 1
                        continue
                    on_page(ce, blk, pg, *page)
            except Hang as e:
                checkpoint()
                log.warning("hang ce%d b%d: %s %s | %s | checkpoint saved -> rc=2, reload the burner and re-run",
                            ce, blk, type(e.__cause__).__name__, str(e)[:60], counts())
                return 2
            if end_block:
                end_block(ce, blk, errors)
            if errors < npages:
                scan.done.add((ce, blk))
                scan.lost += errors
            else:
                # Known limit: a never-readable block keeps every pass at rc=3.
                scan.unread += 1
            # counted from the last save: skipped blocks never get here, and unread blocks keep the journal sync moving
            if len(scan.done) + scan.unread - saved >= every or stop:
                checkpoint()
                log.info("CE%d b%d | %s | %.0fs", ce, blk, counts(), time.time() - t0)
        if stop:
            break
    if len(scan.done) + scan.unread != saved:  # no second write right after a stop or a periodic save
        checkpoint()
    if len(scan.done) != si["ce_count"] * si["blocks_per_die"]:
        log.warning(
            "stopped at %d blocks, %d without a readable page, %d page read errors, checkpoint saved, re-run to resume%s",
            len(scan.done),
            scan.unread,
            scan.page_errors,
            f" | {status()}" if status else "",
        )
        return 3
    return None


def lost_rc(scan: Scan, log: logging.Logger = LOG) -> int | None:
    """4 with a warning when done blocks lost pages, else None."""
    if scan.lost:
        log.warning("finished with %d lost pages in done blocks, their frames are missing", scan.lost)
        return 4
    return None

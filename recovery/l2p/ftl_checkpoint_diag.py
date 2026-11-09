#!/usr/bin/env python3
"""
ftl_checkpoint_diag.py: read-only check whether the current L2P copy is readable, 0x78 or erased.

The current copy has the highest seq among the e8ffff1f blocks.
- one copy readable or 0x78, the rest erased: single point of failure, an FTL mount patch can help.
- all copies erased or 0x78: L2P is gone, no patch will help.
- read-error, or page 0 unread in the capture_re.py scan: erasure is unproven.

Reads only: SATAFIRM unlock, no NAND writes, no DLMC. The reflash gate parses the report lines.
On a hang it cold-boots via the rig and resumes from ftl-ckpt-diag.json.

--skip-hang: leave blocks with a HANG entry unread.
--ce N[,N...]: read only the blocks on these CEs.
--skip-page N[,N...]: send no read for these pSLC pages. Some pages hang the drive.

Input: sram-wide.bin, ftl-blocks.json or S11_FTL_BLOCKS with ftl-blocks-unread.json beside it, S11_XOR0561, S11_VUC_KEYS.

  python3-rawio -I recovery/l2p/ftl_checkpoint_diag.py [--skip-hang] [--ce N[,N...]]... [--skip-page N[,N...]]...
"""
from __future__ import annotations

import os, sys, json, glob, hashlib
from collections import Counter
from collections.abc import Set
from typing import TypeAlias, TypedDict
SK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.dont_write_bytecode = True
sys.path.insert(0, SK + "/common")
sys.path.insert(0, SK + "/rig")
sys.path.insert(0, SK + "/raw-scan")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # -I drops the script directory
import checkpoint
import config
import sram_cache
import pagemeta
import s11vuc as v
import s11fw
import rig_corsair as R

log = config.get_logger("ckpt-diag")
VALS: set[int] = set()  # L2P cache values, filled in main()
READ_ERR = "read-error"
PHYS_FRAMES = config.phys_frames()  # upper bound of the 28-bit physical frame index
COPY_HDR = "e8ffff1f"  # page 0 header of the blocks with a real block-seq


class BlockState(TypedDict, total=False):
    seq: int
    hdr: str
    cls: dict[int | str, str]
    best_hit: int
    verdict: str
    err: str
    attempts: int


DiagState: TypeAlias = dict[str, BlockState]


def unread_path() -> str:
    return os.path.join(os.path.dirname(config.ftl_blocks_path()), "ftl-blocks-unread.json")


def unread_count() -> int | None:
    """Count of blocks capture_re.py could not classify, None when the list is missing."""
    path = unread_path()
    return len(json.load(open(path))) if os.path.exists(path) else None


def inputs(out: str) -> list[str]:
    """Path and sha256 of each input and VUC key file, or "absent". Never the content."""
    keys = os.environ.get("S11_VUC_KEYS")
    files = [
        os.path.join(out, "sram-wide.bin"),
        config.ftl_blocks_path(),
        unread_path(),
        config.xor0561_path(),
    ]
    if keys:
        files += (
            sorted(glob.glob(os.path.join(glob.escape(keys), "vuc_key*.bin")))
            or [os.path.join(keys, "vuc_key*.bin")]
        )
    else:
        files.append("S11_VUC_KEYS")
    digests = []
    for path in files:
        if os.path.isfile(path):
            with open(path, "rb") as f:
                path += " sha256=" + hashlib.file_digest(f, "sha256").hexdigest()
        else:
            path += " absent"
        digests.append(path)
    return digests


def cache_values(out: str) -> set[int]:
    return sram_cache.cache_values(out, PHYS_FRAMES)


def open_drive() -> tuple[v.Drive, v.SysInfo, str]:
    d = v.Drive()
    m = v.identity(d.identify())[0]
    if d.sysinfo()["vuc_mode"] != 3:
        d.unlock()
    return d, d.sysinfo(), m


def rank_copies(
    state: DiagState,
    blocks: dict[tuple[int, int], str],
) -> tuple[list[tuple[int, str, str]], int]:
    """The e8ffff1f blocks with a seq, highest first, and the count of those without one."""
    copies = [f"{ce}:{blk}" for (ce, blk), hdr in blocks.items() if hdr == COPY_HDR]
    entries = [(k, state.get(k, {})) for k in copies]
    known = [
        (s["seq"], k, s["verdict"])
        for k, s in entries
        if s.get("seq") and s.get("hdr", "").startswith(COPY_HDR)
    ]
    return sorted(known, reverse=True), len(copies) - len(known)


def read_checked(  # type: ignore[return]
    d: v.Drive,
    si: v.SysInfo,
    ce: int,
    blk: int,
    pg: int,
    cls: dict[int | str, str],
    pslc: bool = True,
) -> tuple[bytes, bytes] | None:
    """Page data and meta, or None on an ATA error. The error goes to cls."""
    try:
        return d.read_page(si, ce, blk, pg, pslc=pslc)
    except v.VucNoRegisters:
        raise  # no error registers: main() treats it as a hang
    except v.VucError as e:
        log.info("  read error ce%s b%s p%s: %s", ce, blk, pg, str(e)[:120])
        cls[pg] = READ_ERR


def read_block(
    d: v.Drive,
    si: v.SysInfo,
    ce: int,
    blk: int,
    kind: str,
    skip: Set[int] = frozenset(),
) -> BlockState:
    """Read page 0 meta (TLC) and every content page (pSLC). kind is the block header from the map.

    Raises on a hang. A VucError costs only its page. One on page 0 leaves out seq and hdr.
    """
    cls: dict[int | str, str] = {}
    page0 = read_checked(d, si, ce, blk, 0, cls, pslc=False)
    head: BlockState = (
        {"seq": pagemeta.seq16(page0[1]), "hdr": page0[1][:16].hex()}
        if page0
        else {}
    )
    best_hit = 0
    # Page 0 of a 9283b669 block reads as the XOR stream and would look like data.
    # After a failed TLC read, skip pSLC page 0 so its read-error stays.
    for pg in range(0 if kind == COPY_HDR and page0 else 1, si["pages_per_block"]):
        if pg in skip:
            cls[pg] = "skipped"
            continue
        got = read_checked(d, si, ce, blk, pg, cls)
        if got is None:
            continue
        c, hit = sram_cache.classify(got[0], s11fw.xor0561, VALS)
        cls[pg] = f"{c}:{hit}" if hit else c
        best_hit = max(best_hit, hit)
    classes = {x.split(":")[0] for x in cls.values()}
    verdict = ("L2P-DATA" if best_hit >= sram_cache.L2P_HITS else
               "data" if "data" in classes else
               "0x78" if "0x78" in classes else
               READ_ERR if READ_ERR in classes else "erased")
    return {**head, "cls": cls, "best_hit": best_hit, "verdict": verdict}


USAGE = "usage: ftl_checkpoint_diag.py [--skip-hang] [--ce N[,N...]]... [--skip-page N[,N...]]..."


def parse_args(argv: list[str]) -> tuple[bool, set[int] | None, Set[int]]:
    """Parse the arguments into --skip-hang, the --ce set (None without --ce) and the --skip-page set.

    Any other argument exits with the usage line. A typo then cannot start a run.
    """
    skip_hang = False
    ces: set[int] | None = None
    skip: frozenset[int] = frozenset()
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--skip-hang":
            skip_hang = True
        elif arg == "--ce" and args and all(n.isdecimal() for n in args[0].split(",")):
            ces = (ces or set()) | {int(n) for n in args.pop(0).split(",")}
        elif arg == "--skip-page" and args and all(n.isdecimal() for n in args[0].split(",")):
            skip |= {int(n) for n in args.pop(0).split(",")}
        else:
            raise SystemExit(USAGE)
    return skip_hang, ces, skip


def main(
    skip_hang: bool = False,
    ces: set[int] | None = None,
    skip: Set[int] = frozenset(),
) -> None:
    global VALS
    out = config.output_dir()
    VALS = cache_values(out)
    s11fw.xor0561_stream()  # fail here on a missing stream. Inside read_block() it would look like a hang
    state_path = os.path.join(out, "ftl-ckpt-diag.json")
    blocks = config.ftl_blocks()
    if COPY_HDR not in blocks.values():  # a report with no copy checked would pass the reflash gate
        raise SystemExit(f"FTL-meta block map holds no {COPY_HDR} block, nothing to read: no verdict on the L2P copies")
    in_map = {ce for ce, _ in blocks}
    if ces is not None and not ces <= in_map:  # a mistyped CE would read nothing and still power-cycle the drive
        raise SystemExit(f"--ce {sorted(ces - in_map)} has no block in the FTL-meta block map, its CEs are {sorted(in_map)}")
    other = {f"{ce}:{blk}" for ce, blk in blocks if ces is not None and ce not in ces}
    unread = unread_count()  # load before touching the rig so a bad list fails early
    used = inputs(out)
    for line in used:
        log.info("input %s", line)
    # Journal the inputs the way RigC.cycle() does, ahead of its CYCLE and IDENTIFY.
    config.journal_append(
        R.require_access(),
        os.path.realpath(config.device_port()),
        "ftl_checkpoint_diag",
        f"inputs: {'; '.join(used)}",
    )
    state: DiagState = json.load(open(state_path)) if os.path.exists(state_path) else {}
    rig = R.RigC()
    # every run starts with a cold boot: the drive may be off or wedged
    log.info("rig PWR ON / cold: %s", rig.cycle(off_ms=3000))
    d, si, model = open_drive()
    log.info("model %s vuc_mode %s npages %s", model, si["vuc_mode"], si["pages_per_block"])
    npages = si["pages_per_block"]
    if skip and not skip <= set(range(1, npages)):  # page 0 holds the seq and must be read
        raise SystemExit(f"--skip-page {sorted(skip)} must lie in 1..{npages - 1}")
    # reread HANG and partial entries: a hang can clear, a partial list can hide content
    finished = {k for k, s in state.items() if len(s.get("cls", ())) >= npages - 1}
    hung = {k for k, s in state.items() if skip_hang and s.get("verdict") == "HANG"}
    log.info("blocks: %d already done: %d", len(blocks), len(finished))
    done = 0
    # HANG blocks last so a hang cannot starve the others. The sort is stable
    for ce, blk in sorted(
        blocks,
        key=lambda b: state.get(f"{b[0]}:{b[1]}", {}).get("verdict") == "HANG",
    ):
        key = f"{ce}:{blk}"
        if key in finished or key in hung or key in other:
            continue
        for attempt in range(1 + state.get(key, {}).get("attempts", 0), 3):
            try:
                state[key] = read_block(d, si, ce, blk, blocks[ce, blk], skip)
                break
            except (v.sgio.SgioError, OSError, v.VucNoRegisters) as e:  # hang or lost device. Per-page ATA errors stay in read_checked()
                msg = str(e)[:60]
                try:
                    d.close()
                except Exception:
                    pass
                # no cls keeps the block unread. Dropping attempts after try 2 gives a rerun two fresh tries
                state[key] = {"verdict": "HANG", "err": msg, **({"attempts": 1} if attempt == 1 else {})}
                checkpoint.write_atomic(state_path, json.dumps(state).encode())
                # log before the cold boot: a failed reopen inside rig.cycle() ends the run
                log.info("  hang ce%s b%s (%s) -> cold boot", ce, blk, msg)
                log.info("  cold boot: %s", rig.cycle(off_ms=4000))
                try:
                    d, si, model = open_drive()
                except Exception as e2:
                    # the saved HANG entry makes the next run read this block last
                    raise SystemExit(f"reopen failed after cold boot at ce{ce} b{blk}: {str(e2)[:60]}")
        checkpoint.write_atomic(state_path, json.dumps(state).encode())
        done += 1
        if done % 5 == 0 or state[key].get("verdict") in ("L2P-DATA", "data"):
            log.info("  [%d/%d] ce%s b%s: seq=%s -> %s hit=%s", len(state), len(blocks), ce, blk,
                     state[key].get("seq"), state[key]["verdict"], state[key].get("best_hit"))
    tally = Counter(s["verdict"] for s in state.values())
    readable = [(k, s) for k, s in state.items() if s["verdict"] in ("L2P-DATA", "data", "0x78")]
    ranked, no_seq = rank_copies(state, blocks)
    print("block classification:", dict(tally))
    print(f"top-5 {COPY_HDR} blocks by block-seq:", ranked[:5])
    outside = "unknown" if unread is None else unread
    if ranked and not no_seq and unread == 0:
        top = [r for r in ranked if r[0] == ranked[0][0]]
        print(f"current copy: seq {ranked[0][0]} in {len(top)} blocks:", dict(Counter(r[2] for r in top)))
    else:
        print(f"current copy: not established, {COPY_HDR} blocks without a seq: {no_seq}, blocks outside this read:", outside)
    # Only the copy line may contain the gate phrase "blocks with readable content".
    print("all FTL-meta blocks with content (L2P-DATA/data):",
          sum(1 for _, s in readable if s["verdict"] in ("L2P-DATA", "data")))
    copies = {f"{ce}:{blk}" for (ce, blk), hdr in blocks.items() if hdr == COPY_HDR}
    print(f"{COPY_HDR} blocks with readable content (L2P-DATA/data):",
          sum(1 for k, s in readable if k in copies and s["verdict"] in ("L2P-DATA", "data")))
    print("blocks 0x78 (decoder-fail, content physically present):",
          sum(1 for _, s in readable if s["verdict"] == "0x78"))
    print("blocks erased:", tally.get("erased", 0), " read-error:", tally.get(READ_ERR, 0),
          " HANG:", tally.get("HANG", 0))
    if skip_hang:
        print("HANG blocks skipped by --skip-hang, not read in this run:", sorted(hung))
    if ces is not None:
        print("CEs selected by --ce:", sorted(ces))
        print("blocks of the CEs outside --ce left unread (a full read needs 0):", len(other - finished))
    # count from the state so later runs still show the partial blocks
    print("pages marked skipped in the state (a full read needs 0):",
          sum(c == "skipped" for s in state.values() for c in s.get("cls", {}).values()))
    print("pages with an ATA read error:",
          sum(c == READ_ERR for s in state.values() for c in s.get("cls", {}).values()))
    print("blocks outside this read, page 0 unread in the capture_re.py scan (reflash needs 0):", outside)
    print("entries kept unread from the state file (a repeat needs 0):", len(state) - done)
    print("state:", state_path)
    try:
        rig.rig.command("PWR OFF")
    except Exception:
        pass


if __name__ == "__main__":
    skip_hang, ces, skip = parse_args(sys.argv[1:])
    main(skip_hang=skip_hang, ces=ces, skip=skip)

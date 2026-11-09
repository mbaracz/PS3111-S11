#!/usr/bin/env python3
"""
checkpoint.py: crash-safe outputs of the image scans recover.py and build_u24.py.

save() makes the image, the best-key table and the state durable, in that order.
A resume then rescans any block missing from the state.
"""
from __future__ import annotations

import array
import json
import os
from typing import BinaryIO


def write_atomic(path: str, data: bytes | array.array[int]) -> None:
    """Replace path in one step. An interrupted write leaves the previous file whole."""
    with open(path + ".tmp", "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + ".tmp", path)


def save(
    outf: BinaryIO,
    bestf: str,
    state: str,
    best: array.array[int],
    done: set[tuple[int, int]],
    lost: int = 0,
) -> None:
    """Make the open image, the best-key table and the state durable, in this order."""
    outf.flush()
    os.fsync(outf.fileno())
    write_atomic(bestf, best)
    write_atomic(state, json.dumps({"done": sorted(done), "lost_pages": lost}).encode())


def load(
    out: str,
    bestf: str,
    state: str,
    typecode: str,
    nframes: int,
    image_bytes: int,
) -> tuple[array.array[int], set[tuple[int, int]], int]:
    """Best-key table, done set and lost pages from a complete set of outputs. Starts a new set when none exists.

    Exits on a partial set, a table of another size, a cut image or an unreadable state. A resume makes the image owner-only.
    """
    best = array.array(typecode, [0]) * nframes
    missing = [p for p in (out, bestf, state) if not os.path.exists(p)]
    if len(missing) == 3:
        with open(out, "wb") as f:
            f.truncate(image_bytes)
            # saved at once, so a crash before the first checkpoint can resume
            save(f, bestf, state, best, set())
        return best, set(), 0
    if missing:
        raise SystemExit(f"partial scan outputs, missing {', '.join(missing)}: move the others away or restore the missing files")
    os.chmod(out, os.stat(out).st_mode & 0o700)  # the owner bits stay, so a read-only image keeps refusing the scan
    size = best.itemsize * nframes
    if os.path.getsize(bestf) != size:
        raise SystemExit(f"{bestf} is not {size} B: move the outputs away or restore the table")
    if os.path.getsize(out) < image_bytes:  # the last frame may run past image_bytes. A shorter image lost frames of done blocks
        raise SystemExit(f"{out} is shorter than {image_bytes} B: move the outputs away or restore the image")
    with open(bestf, "rb") as f:
        best = array.array(typecode, f.read())
    try:
        with open(state) as f:
            st = json.load(f)
        done = set(tuple(x) for x in st["done"])
    except (ValueError, KeyError, TypeError) as e:
        raise SystemExit(f"{state} is unreadable ({type(e).__name__}): move the outputs away or restore the state") from e
    return best, done, st.get("lost_pages", 0)

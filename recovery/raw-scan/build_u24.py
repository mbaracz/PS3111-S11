#!/usr/bin/env python3
"""
build_u24.py: rebuild the logical image with the u24 arbiter (key = meta[4:7]) in place of u16 seq@5.

Runs the recover.py scan (recover.scan_image) with another key, image, table and state.
Reads only. The drive must be in burner mode.
VUC is unlocked when needed with the key from S11_VUC_KEYS.

Resumable. The outputs are the image, the best-key table and the state.
A start with only some of them stops. Move them away for a new scan.

Output: the configured output directory, owner-only.

Exit:
  image path printed = done
  rc=2 = transport hang or a reply without ATA registers, reload the burner and re-run
  rc=3 = stop signal or a block with no readable page, re-run to resume
  rc=4 = finished with lost pages (the sum is kept across runs)

    python3-rawio -I recovery/raw-scan/build_u24.py
"""
from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
import pagemeta
import recover

log = config.get_logger("build-u24")


def main() -> int | None:
    out = config.private_dir()
    image = os.path.join(out, "recover-u24.img")
    bestf = os.path.join(out, "u24-best.bin")
    state = os.path.join(out, "u24-state.json")
    return recover.scan_image(image, bestf, state, "I", pagemeta.key24, log)


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    sys.exit(main())

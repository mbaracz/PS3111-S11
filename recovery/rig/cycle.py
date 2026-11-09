#!/usr/bin/env python3
"""Power cycle a PS3111 drive through the rig and wait for a given mode after boot.

Modes: satafirm (SATAFIRM S11), normal (a model listed in S11_MODELS), burner (SATABURN SB), rom (PS3111).
Env: S11_PORT, S11_RIG_PORT, S11_OUTPUT (command journal), S11_MODELS (needed for --target normal).
Exits before the first cycle without CAP_SYS_RAWIO (python3-rawio), node read access or a writable journal.
With --target, the run stops at an unknown model or at no model within rig_corsair.MODE_WAIT_S seconds.
The drive then stays powered.

    python3-rawio -I cycle.py                              # one cycle, print the mode
    python3-rawio -I cycle.py --target normal --tries 60   # cycle until normal mode (needs S11_MODELS)
Exit: 0 target reached, 1 target not reached, also when an unknown model or an empty mode ended the run.
"""
from __future__ import annotations

import argparse
import os
import sys

RIG = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, RIG)
sys.path.insert(0, os.path.join(RIG, "..", "common"))
import config  # noqa: E402
import rig_corsair as rc  # noqa: E402

log = config.get_logger("cycle")


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--target", choices=("any", "satafirm", "normal"), default="any")
    ap.add_argument("--tries", type=int, default=10, help="maximum number of cycles (default 10)")
    ap.add_argument("--off-ms", type=int, default=3000, help="power-off interval in ms")
    a = ap.parse_args()
    if a.target == "normal":
        if not rc.normal_models():
            sys.exit("--target normal needs the model the drive reports in that mode (set S11_MODELS)")
        rc.warn_short_models()
    mode = ""
    with rc.RigC() as r:
        for i in range(1 if a.target == "any" else a.tries):
            mode = r.cycle(off_ms=a.off_ms)
            log.info("cycle %d: mode %r", i + 1, mode)
            if a.target in ("any", mode):
                break
            rc.require_known(mode)
    if a.target != "any" and mode != a.target:
        log.error("target %s not reached in %d cycles", a.target, a.tries)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

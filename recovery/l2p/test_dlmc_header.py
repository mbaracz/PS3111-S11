#!/usr/bin/env python3
"""The four DLMC engineering copies send the same command and 512 B header, checked against a header built by hand."""
from __future__ import annotations

import inspect
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../common")
sys.path.insert(0, HERE + "/../rig")
sys.path.insert(0, HERE + "/../raw-scan")
sys.path.insert(0, HERE)
import capture_re  # noqa: E402
import collect_l2p  # noqa: E402
import ftl_access  # noqa: E402
import l2p_normal  # noqa: E402
import s11vuc as v  # noqa: E402

# Every nonzero field of the header by offset: "PS" with controller 3111, "SB" with firmware type 1,
# the engineering flag 0x33 and the end marker. The other bytes are zero.
FIELDS = {0: b"PS\x0c\x27", 21: b"SB\x01", 53: b"\x33", 510: b"\x55\xaa"}
COPIES = [capture_re.eng, collect_l2p.eng, ftl_access.eng, l2p_normal.dlmc_engineering]


class Recorder:
    """Records each _ata() call by the signature of the real Drive._ata(), defaults filled in, without its label."""

    def __init__(self) -> None:
        self.calls: list[dict[str, object]] = []

    def _ata(self, *args: object, **kwargs: object) -> None:
        call = inspect.signature(v.Drive._ata).bind(self, *args, **kwargs)
        call.apply_defaults()
        self.calls.append(
            {name: value for name, value in call.arguments.items() if name not in ("self", "what")},
        )


def selftest() -> None:
    header = bytearray(512)
    for offset, field in FIELDS.items():
        header[offset:offset + len(field)] = field
    sent = dict(command=0x92, feature=0x07, count=0, lba=0, device=0, data_in=0, data_out=bytes(header))
    for send in COPIES:
        drive = Recorder()
        send(drive)
        assert drive.calls == [sent], (send.__module__, drive.calls)
    print("selftest OK")


if __name__ == "__main__":
    selftest()

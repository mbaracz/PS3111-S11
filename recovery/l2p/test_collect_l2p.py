#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
from typing import Self, cast
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../common")
sys.path.insert(0, HERE + "/../rig")
sys.path.insert(0, HERE + "/../raw-scan")
sys.path.insert(0, HERE)
import collect_l2p  # noqa: E402
import rig_corsair as R  # noqa: E402
import s11vuc as v  # noqa: E402


def selftest() -> None:
    first_lba = {0: 8, 1: 72, 2: 136, 3: 200}  # one per CE, so a page served from the wrong CE shows in the pairs
    # Zero frames over a zero reference prove nothing, so they never give a pair:
    # every frame of CE 3, and frame 3 of CE 2, inside a page with content.
    zero_frames = {(2, 3), (3, 0), (3, 1), (3, 2), (3, 3)}

    def lbas(ce: int) -> list[int]:
        return [first_lba[ce] + 8 * fr for fr in range(4)]

    def frame(ce: int, fr: int) -> bytes:
        """Zeros for a zero frame, else 4 KiB unique to its LBA: a frame compared at the wrong offset does not match."""
        if (ce, fr) in zero_frames:
            return bytes(4096)
        return struct.pack("<I", lbas(ce)[fr]) * 1024

    def current(*ces: int) -> set[tuple[int, int, int]]:
        """The (ce, fr, lba) pairs main() must store for these CEs: every frame but the zero ones."""
        return {
            (ce, fr, lba)
            for ce in ces
            for fr, lba in enumerate(lbas(ce))
            if (ce, fr) not in zero_frames
        }

    class FakeDrive:
        hang_ce: int | None = None
        failure: Exception | None = None  # raised by every page read on hang_ce
        sram_failure: Exception | None = None

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def identify(self) -> bytes:
            return bytes(512)

        def sysinfo(self) -> v.SysInfo:
            return cast(v.SysInfo, dict(vuc_mode=3, ce_count=len(first_lba)))

        def read_sram(self, address: int, size: int) -> bytes:
            if self.sram_failure:
                raise self.sram_failure
            return b""

        def read_page(self, si: v.SysInfo, ce: int, blk: int, pg: int) -> tuple[bytes, bytes]:
            if ce == self.hang_ce:
                raise cast(Exception, self.failure)
            meta = bytearray(512)
            if (blk, pg) == (400, 0):
                meta[5] = 1
                for fr, lba in enumerate(lbas(ce)):
                    struct.pack_into("<I", meta, 0x10 + 0x10 * fr, lba)
            return b"".join(frame(ce, fr) for fr in range(4)), bytes(meta)

    def run(
        tmp: str,
        hang_ce: int | None = None,
        failure: Exception | None = None,
        sram_failure: Exception | None = None,
    ) -> set[tuple[int, int, int]] | None:
        """Run main() in a new directory and return the saved (ce, fr, lba) pairs, or None without a pair file.

        The run must end with the set failure. A plain ATA error or no failure lets it finish.
        """
        ended = failure or sram_failure
        out = os.path.join(tmp, f"out-{hang_ce}-{type(ended).__name__}")
        FakeDrive.hang_ce = hang_ce
        FakeDrive.failure = failure
        FakeDrive.sram_failure = sram_failure
        with mock.patch.dict(os.environ, S11_OUTPUT=out):
            try:
                collect_l2p.main()
            except (v.sgio.SgioError, v.VucError) as e:
                assert e is ended, e
            else:
                assert ended is None or type(ended) is v.VucError, ended
        pairs = os.path.join(out, "l2p-controlled-pairs.json")
        if not os.path.exists(pairs):
            return None
        return {(p["ce"], p["fr"], p["lba"]) for p in json.load(open(pairs))}

    collect_l2p.log.disabled = True
    with (
        tempfile.TemporaryDirectory() as tmp,
        mock.patch.object(v, "Drive", FakeDrive),
        mock.patch.object(R, "require_normal", lambda model: None),
    ):
        image = os.path.join(tmp, "image")
        with open(image, "wb") as f:
            f.truncate(1 << 20)
            for ce in first_lba:  # the reference holds every frame the drive serves
                for fr, lba in enumerate(lbas(ce)):
                    f.seek(lba * 512)
                    f.write(frame(ce, fr))
        with mock.patch.dict(os.environ, S11_REFERENCE=image):
            assert run(tmp) == current(0, 1, 2, 3)
            # pairs before a hang or a reply without registers are on disk
            for failure in (v.sgio.SgioError("host_status=0x04"), v.VucNoRegisters("x")):
                assert run(tmp, hang_ce=2, failure=failure) == current(0, 1)
            # an ATA error on the pages of a CE costs only those pages
            assert run(tmp, hang_ce=2, failure=v.VucError("x")) == current(0, 1, 3)
            # on the SRAM read a reply without registers ends the run, a plain ATA error only ends the dump
            assert run(tmp, sram_failure=v.VucNoRegisters("x")) is None
            assert run(tmp, sram_failure=v.VucError("x")) == current(0, 1, 2, 3)
            # permissive umask and an open directory still end with mode 700 and owner-only files
            FakeDrive.sram_failure = None
            opened = os.path.join(tmp, "opened")
            os.mkdir(opened)
            os.umask(0o002)
            os.chmod(opened, 0o775)
            with mock.patch.dict(os.environ, S11_OUTPUT=opened):
                collect_l2p.main()
            assert os.stat(opened).st_mode & 0o777 == 0o700
            assert sorted(os.listdir(opened)) == ["l2p-controlled-pairs.json", "sram-l2p-full.bin"]
            assert all(entry.stat().st_mode & 0o777 == 0o600 for entry in os.scandir(opened))
        # a missing reference and a shared output directory stop the run before the first drive command
        stop_envs = [
            ({"S11_REFERENCE": ""}, "S11_REFERENCE"),
            ({"S11_OUTPUT": os.path.join(tmp, "shared")}, "shared"),
        ]
        for env, why in stop_envs:
            os.makedirs(os.path.join(tmp, "shared"), exist_ok=True)
            os.chmod(os.path.join(tmp, "shared"), 0o1777)
            with (
                mock.patch.dict(
                    os.environ,
                    {"S11_REFERENCE": image, "S11_OUTPUT": os.path.join(tmp, f"stop-{why}"), **env},
                ),
                mock.patch.object(
                    v,
                    "Drive",
                    mock.Mock(side_effect=AssertionError("drive reached")),
                ),
            ):
                try:
                    collect_l2p.main()
                except SystemExit as e:
                    assert why in str(e), e
                else:
                    raise AssertionError(f"ran without {why}")
    print("selftest OK")


if __name__ == "__main__":
    selftest()

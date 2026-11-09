#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import struct
import sys
import tempfile
from typing import Any, Self, cast
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../common")
sys.path.insert(0, HERE + "/../rig")
sys.path.insert(0, HERE + "/../raw-scan")
sys.path.insert(0, HERE)
import capture_re  # noqa: E402
import config  # noqa: E402
import rig_corsair as R  # noqa: E402
import s11vuc as v  # noqa: E402


def selftest() -> None:
    # page 0 headers: two FTL-meta blocks and a data block
    headers = {
        (0, 1): bytes.fromhex("e8ffff1f"),
        (1, 2): bytes.fromhex("9283b669"),
        (1, 3): bytes.fromhex("01020304"),
    }

    class FakeDrive:
        hang: tuple[int, int, int] | None = None  # (ce, blk, pg) of the read failing like a hung drive
        bad: tuple[int, int, int] | None = None  # (ce, blk, pg) of the read with an ATA error

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def identify(self) -> bytes:
            return bytes(512)

        def sysinfo(self) -> v.SysInfo:
            return cast(
                v.SysInfo,
                dict(
                    vuc_mode=3,
                    ce_count=2,
                    blocks_per_die=4,
                    pages_per_block=8,
                    sectors_per_page=32,
                ),
            )

        def read_sram(self, address: int, size: int) -> bytes:
            return b""

        def read_page(self, si: v.SysInfo, ce: int, blk: int, pg: int) -> tuple[bytes, bytes]:
            if (ce, blk, pg) == self.hang:
                raise v.sgio.SgioError("host_status=0x04")
            if (ce, blk, pg) == self.bad:
                raise v.VucError("READ_FLASH: sense")
            meta = bytearray(512)
            meta[:4] = headers.get((ce, blk), bytes(4)) if pg == 0 else bytes(4)
            meta[5] = 1
            struct.pack_into("<I", meta, 0x10, 8)
            return bytes(16384), bytes(meta)

    def run(
        hang: tuple[int, int, int] | None = None,
        bad: tuple[int, int, int] | None = None,
    ) -> dict[str, Any]:
        """Run main() in a new directory and return the JSON outputs by name."""
        out = os.path.join(tmp, f"out-{hang}-{bad}")
        FakeDrive.hang, FakeDrive.bad = hang, bad
        with mock.patch.dict(os.environ, S11_OUTPUT=out, S11_REFERENCE=image, S11_SUPERBLOCK=""):
            try:
                capture_re.main()
            except v.sgio.SgioError:
                assert hang
            else:
                assert not hang
        return {n: json.load(open(os.path.join(out, n))) for n in os.listdir(out) if ".json" in n}

    capture_re.log.disabled = True
    with (
        tempfile.TemporaryDirectory() as tmp,
        mock.patch.object(v, "Drive", FakeDrive),
        mock.patch.object(R, "require_normal", lambda model: None),
    ):
        image = os.path.join(tmp, "image")
        with open(image, "wb") as f:
            f.truncate(1 << 20)  # zeros match the fake drive's pages, so every frame is current
        whole = {"0:1": "e8ffff1f", "1:2": "9283b669"}
        got = run()
        assert sorted(got) == ["dense-superblock.json", "ftl-blocks-unread.json", "ftl-blocks.json"]
        assert got["ftl-blocks.json"] == whole and got["ftl-blocks-unread.json"] == {}
        assert len(got["dense-superblock.json"]) == len(config.SB_EXAMPLE) * 8
        # a cut scan leaves only the .partial map
        assert run((1, 0, 0)) == {"ftl-blocks.json.partial": {"0:1": "e8ffff1f"}}
        # a hang inside the fifth block of the sample keeps the pages read before it
        got = run((1, 480, 3))
        assert got["ftl-blocks.json"] == whole and len(got["dense-superblock.json"]) == 4 * 8 + 3
        # an ATA error on page 0 puts the block on the unread list. The list survives a later hang
        unread = {"0:1": "READ_FLASH: sense"}
        got = run(bad=(0, 1, 0))
        assert got["ftl-blocks.json"] == {"1:2": "9283b669"} and got["ftl-blocks-unread.json"] == unread
        assert run((1, 0, 0), (0, 1, 0)) == {"ftl-blocks-unread.json": unread}
        # an ATA error on a later page of an FTL-meta block leaves the block in the map
        got = run(bad=(0, 1, 1))
        assert got["ftl-blocks.json"] == whole and got["ftl-blocks-unread.json"] == {}
        # the unread list alone blocks a repeat
        stale = os.path.join(tmp, "stale")
        os.mkdir(stale)
        open(os.path.join(stale, "ftl-blocks-unread.json"), "x").close()
        with mock.patch.dict(os.environ, S11_OUTPUT=stale, S11_REFERENCE=image, S11_SUPERBLOCK=""):
            try:
                capture_re.main()
            except SystemExit as e:
                assert "existing output" in cast(str, e.code)
            else:
                raise AssertionError("an old unread list was left in place")
        # permissive umask and an open directory still end with mode 700 and owner-only files
        FakeDrive.hang, FakeDrive.bad = None, None
        opened = os.path.join(tmp, "opened")
        os.mkdir(opened)
        os.umask(0o002)
        os.chmod(opened, 0o775)
        with mock.patch.dict(os.environ, S11_OUTPUT=opened, S11_REFERENCE=image, S11_SUPERBLOCK=""):
            capture_re.main()
        assert os.stat(opened).st_mode & 0o777 == 0o700
        assert "ftl-raw-ce0-b1.bin" in os.listdir(opened)
        assert all(entry.stat().st_mode & 0o777 == 0o600 for entry in os.scandir(opened))
    print("selftest OK")


if __name__ == "__main__":
    selftest()

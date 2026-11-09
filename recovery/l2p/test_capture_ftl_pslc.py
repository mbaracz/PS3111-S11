#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import resource
import struct
import sys
import tempfile
from typing import Self, cast
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "raw-scan"))
import capture_ftl_pslc as M  # noqa: E402
import sram_cache  # noqa: E402
import s11fw  # noqa: E402
import s11vuc as v  # noqa: E402


def selftest() -> None:
    ks = bytes(i % 251 + 1 for i in range(16384))  # nonzero, like the real stream
    s11fw.xor0561_stream = lambda: ks
    entry = 0x60000001
    plain = struct.pack("<I", entry) * 50 + bytes(16184)  # exactly at the coverage threshold
    scrambled = bytes(a ^ b for a, b in zip(plain, ks))
    pages = {(1, 0): plain, (1, 8): scrambled, (2, 0): struct.pack("<I", entry) * 49 + bytes(16188)}
    both = {"0:1:0": 50, "0:1:8": 50}

    class FakeDrive:
        opened = 0
        error: Exception | None = None  # raised by the read of block 1 page 8, or every read if every
        every = False

        def __init__(self) -> None:
            FakeDrive.opened += 1

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def identify(self) -> bytes:
            return bytes(512)

        def sysinfo(self) -> v.SysInfo:
            return cast(v.SysInfo, dict(vuc_mode=3, pages_per_block=16))

        def read_page(
            self,
            si: v.SysInfo,
            ce: int,
            blk: int,
            pg: int,
            pslc: bool = False,
        ) -> tuple[bytes, bytes]:
            if self.error and (self.every or (blk, pg) == (1, 8)):
                raise self.error
            return pages.get((blk, pg), b"\x78" * 16384), bytes(512)

    def run(
        error: Exception | None = None,
        left: str | None = None,
        every: bool = False,
    ) -> tuple[BaseException | None, object]:
        """Run main() on a clean directory. Return the ending exception and the saved map.

        left names a file to plant as an earlier run's output.
        """
        FakeDrive.error, FakeDrive.every = error, every
        mpath = os.path.join(tmp, "ftl-pslc-map.json")
        for name in os.listdir(tmp):
            if name.startswith("ftl-pslc-"):
                os.remove(os.path.join(tmp, name))
        if left:
            with open(os.path.join(tmp, left), "w") as f:
                f.write("{}")
        ended = None
        try:
            M.main()
        except (SystemExit, ValueError, OSError) as e:
            ended = e
        return ended, json.load(open(mpath)) if os.path.exists(mpath) else None

    M.log.disabled = True
    with (
        tempfile.TemporaryDirectory() as tmp,
        mock.patch.object(v, "Drive", FakeDrive),
        mock.patch.dict(os.environ, S11_OUTPUT=tmp, S11_FTL_BLOCKS=""),
    ):
        with open(os.path.join(tmp, "ftl-blocks.json"), "w") as f:
            json.dump({"0:1": "e8ffff1f", "0:2": "e8ffff1f"}, f)
        wide = os.path.join(tmp, "sram-wide.bin")
        with open(wide, "wb") as f:
            f.truncate(sram_cache.CACHE.stop * 4)
            f.seek(sram_cache.CACHE.start * 4)
            f.write(struct.pack("<I", entry))

        with open(wide, "r+b") as f:
            f.seek(sram_cache.CACHE.start * 4 + 4)
            f.write(struct.pack("<2I", 0x60000000 | 99, 0x60000000 | 100))
        with mock.patch.object(M, "PHYS_FRAMES", 100):
            assert M.cache_values(tmp) == {entry, 0x60000000 | 99}

        assert run() == (None, both)
        assert open(os.path.join(tmp, "ftl-pslc-ce0-b1-p8.bin"), "rb").read() == scrambled
        assert not os.path.exists(os.path.join(tmp, "ftl-pslc-ce0-b2-p0.bin"))
        # a permissive umask and an open directory still give mode 700 and owner-only outputs
        os.umask(0o002)
        os.chmod(tmp, 0o775)
        assert run() == (None, both)
        assert os.stat(tmp).st_mode & 0o777 == 0o700
        written = [entry for entry in os.scandir(tmp) if entry.name.startswith("ftl-pslc-")]
        assert len(written) == 3 and all(entry.stat().st_mode & 0o777 == 0o600 for entry in written)
        assert run(v.VucError("x")) == (None, {"0:1:0": 50, "0:1:8": M.READ_ERR})
        # a map of read-errors alone is a success if any other page was read
        with mock.patch.dict(pages, clear=True):
            assert run(v.VucError("x")) == (None, {"0:1:8": M.READ_ERR})
        ended, saved = run(v.VucError("x"), every=True)
        assert isinstance(ended, SystemExit) and ended.code
        assert saved == {f"0:{blk}:{pg}": M.READ_ERR for blk in (1, 2) for pg in (0, 8)}
        empty = os.path.join(tmp, "no-blocks.json")
        with open(empty, "w") as f:
            json.dump({}, f)
        with mock.patch.dict(os.environ, S11_FTL_BLOCKS=empty):
            ended, saved = run()
        assert isinstance(ended, SystemExit) and ended.code and saved == {}
        # a reply without registers leaves no read-error entry
        for failure in (v.sgio.SgioError("host_status=0x04"), OSError("x"), v.VucNoRegisters("x")):
            ended, saved = run(failure)
            assert isinstance(ended, SystemExit) and ended.code and saved == {"0:1:0": 50}
        ended, saved = run(ValueError("x"))
        assert isinstance(ended, ValueError) and saved == {"0:1:0": 50}
        # a failed page write ends the run before its map entry
        limit = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (16000, limit[1]))
        try:
            ended, saved = run()
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, limit)
        assert isinstance(ended, SystemExit) and "ce0 b1" in cast(str, ended.code) and saved == {}
        # a failed map save ends the run and the previous map stays whole
        saves = iter((os.replace, mock.Mock(side_effect=OSError("x"))))
        with mock.patch.object(os, "replace", lambda *a: next(saves)(*a)):
            ended, saved = run()
        assert isinstance(ended, OSError) and saved == both
        for head in (b"\0", b"\xff"):
            pages[1, 0] = head * 64 + plain[:-64]
            assert run() == (None, both)
            assert open(os.path.join(tmp, "ftl-pslc-ce0-b1-p0.bin"), "rb").read() == pages[1, 0]
        opened = FakeDrive.opened
        for left in ("ftl-pslc-ce0-b1-p0.bin", "ftl-pslc-map.json"):
            ended = run(left=left)[0]
            assert (
                isinstance(ended, SystemExit)
                and left in cast(str, ended.code)
                and FakeDrive.opened == opened
            )
        os.truncate(wide, sram_cache.CACHE.stop * 4 - 1)
        ended, saved = run()
        assert (
            isinstance(ended, SystemExit)
            and "truncated" in cast(str, ended.code)
            and saved is None
            and FakeDrive.opened == opened
        )
    print("selftest OK")


if __name__ == "__main__":
    selftest()

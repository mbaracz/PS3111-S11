#!/usr/bin/env python3
from __future__ import annotations

import errno
import json
import os
import resource
import struct
import sys
import tempfile
import time
from collections.abc import Sequence
from typing import Any, Self, cast
from unittest import mock

sys.dont_write_bytecode = True
SK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SK + "/common")
sys.path.insert(0, SK + "/rig")
sys.path.insert(0, SK + "/raw-scan")
import config  # noqa: E402
import ftl_access as M  # noqa: E402
import s11fw  # noqa: E402
import s11vuc as v  # noqa: E402


def selftest() -> None:
    ks = bytes(i % 251 + 1 for i in range(16384))  # nonzero, like the real stream
    s11fw.xor0561_stream = lambda: ks
    assert M.classify(bytes(16384)) == "erased(00)"
    assert M.classify(b"\xff" * 16384) == "erased(ff)"
    assert M.classify(b"\x78" * 16384) == "0x78-sentinel"
    for head in (b"\0", b"\xff"):
        assert M.classify(head * 64 + b"\x01" * 16320).startswith("raw L2P-like=")
    assert M.classify(ks).endswith(f" xor0561 L2P-like=0/4096 printable=0.00 head={bytes(16).hex()}")
    page = struct.pack("<I", 0x60000001) * 4096
    assert M.classify(page).startswith("raw L2P-like=4096/4096 printable=")
    assert " xor0561 L2P-like=4096/4096 " in M.classify(bytes(a ^ b for a, b in zip(page, ks)))
    assert M.classify(b"text" * 4096).startswith("raw L2P-like=0/4096 printable=1.00 ")
    with mock.patch.object(M, "PHYS_FRAMES", 100):
        assert M.form_stats(
            struct.pack("<2I", 0x60000000 | 99, 0x60000000 | 100) + bytes(16376),
        ).startswith("L2P-like=1/4096 ")

    class FakeDrive:
        sent: list[str]

        def __init__(self, mode: int) -> None:
            self.mode, self.sent = mode, []

        def sysinfo(self) -> v.SysInfo:
            return cast(v.SysInfo, dict(vuc_mode=self.mode))

        def _ata(self, what: str, *a: object, **k: object) -> None:
            self.sent.append(what)

        def unlock(self) -> None:
            self.sent.append("unlock")
            self.mode = 3

    with (
        mock.patch.object(time, "sleep", lambda s: None),
        mock.patch.dict(os.environ, S11_MODELS="Any Brand"),
    ):
        unlock_paths = [
            ("SATAFIRM   S11", 2, ["unlock"]),
            ("SATABURN   SB", 2, ["unlock"]),
            ("Any Brand", 1, ["DLMC eng", "unlock"]),
            ("Any Brand", 2, ["DLMC eng", "unlock"]),
            ("SATAFIRM   S11", 3, []),
        ]
        for model, mode, sent in unlock_paths:
            d = FakeDrive(mode)
            assert M.unlock_vuc(d, model)["vuc_mode"] == 3 and d.sent == sent, (model, mode)
        # any other state, ROM included, stops before DLMC or unlock()
        for model, mode in (("SATAFIRM   S11", 1), ("SATABURN   SB", 1), ("PS3111", 2), ("Unknown", 2)):
            d = FakeDrive(mode)
            try:
                M.unlock_vuc(d, model)
            except SystemExit:
                assert not d.sent, (model, mode)
                continue
            raise AssertionError(f"{model} at vuc_mode {mode} was accepted")

    meta = struct.pack("<5xH9xI492x", 1, 8)  # seq 1 and one mapped frame: one entry per dense page

    class ScanDrive:
        failing: Sequence[int] = ()  # read numbers failing like a hung drive
        failure: Exception | None = v.sgio.SgioError("host_status=0x04")
        pages = 32  # pages per block, the dense loop reads every 16th
        reads = 0
        on_disk: Any = None  # result file at the time of the hang
        page = bytes(16384)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def identify(self) -> bytes:
            return bytes(512)

        def sysinfo(self) -> v.SysInfo:
            return cast(v.SysInfo, dict(vuc_mode=3, pages_per_block=self.pages))

        def read_page(
            self,
            si: v.SysInfo,
            ce: int,
            blk: int,
            pg: int,
            pslc: bool = False,
            no_ecc: bool = False,
        ) -> tuple[bytes, bytes]:
            ScanDrive.reads += 1
            if ScanDrive.reads in self.failing and self.failure:
                ScanDrive.on_disk = json.load(open(result))
                raise self.failure
            return self.page, meta

    def dense_run(
        failure: Exception | None = None,
        failing: Sequence[int] | None = None,
    ) -> tuple[BaseException | None, int, bool]:
        """Fail the given reads, by default page 2 of dense block 2. Return the exception, the saved entries and whether main() printed."""
        for name in (result, dpath):
            if os.path.exists(name):
                os.remove(name)
        ScanDrive.failure = failure
        ScanDrive.reads = 0
        ScanDrive.failing = failing or (len(whole) + 4,)
        shown.reset_mock()
        ended = None
        try:
            M.main()
        except (SystemExit, ValueError, OSError) as e:
            ended = e
        return ended, len(json.load(open(dpath))), shown.called

    M.log.disabled = True
    with (
        tempfile.TemporaryDirectory() as tmp,
        mock.patch.object(v, "Drive", ScanDrive),
        mock.patch("builtins.print") as shown,
        mock.patch.dict(
            os.environ,
            S11_OUTPUT=tmp,
            S11_REFERENCE=os.path.join(tmp, "image"),
            S11_FTL_TEST="",
            S11_SUPERBLOCK="",
        ),
    ):
        open(os.environ["S11_REFERENCE"], "wb").close()
        result = os.path.join(tmp, "ftl-access.json")
        dpath = os.path.join(tmp, "ftl-access-dense.json")
        M.main()
        whole = json.load(open(result))
        assert whole.pop("complete") is True and len(whole) == len(M.FTL_TEST_EXAMPLE) * 12
        for name in (result, dpath):
            os.remove(name)
        # a hang at read 31 keeps the 30 reads before it. The two whole blocks were on disk already
        # a reply without registers gets no ERR tag and leaves the same way
        for failure in (v.sgio.SgioError("host_status=0x04"), v.VucNoRegisters("x")):
            if os.path.exists(result):
                os.remove(result)
            ScanDrive.failing = (31,)
            ScanDrive.reads = 0
            ScanDrive.failure = failure
            try:
                M.main()
            except type(failure):
                pass
            else:
                raise AssertionError(f"a hang was swallowed: {failure!r}")
            cut = json.load(open(result))
            assert cut.pop("complete") is False and len(cut) == 30 and cut.items() <= whole.items()
            assert ScanDrive.on_disk.pop("complete") is False and len(ScanDrive.on_disk) == 24
            assert ScanDrive.on_disk.items() <= cut.items()
        with mock.patch.object(v, "Drive", side_effect=AssertionError("drive opened")):
            try:
                M.main()
            except SystemExit as e:
                assert result in str(e), e
            else:
                raise AssertionError("a cut result was overwritten")
        assert dense_run() == (None, len(config.SB_EXAMPLE) * 2, True)
        with mock.patch.object(M.log, "info") as info:
            assert dense_run(v.VucError("x")) == (None, len(config.SB_EXAMPLE) * 2 - 1, True)
        assert mock.call("dense pages with an ATA read error: %d", 1) in info.call_args_list
        assert (
            mock.call("  read error ce%s b%s p%s: %s", *config.SB_EXAMPLE[1], 16, "x")
            in info.call_args_list
        )
        dense_reads = range(len(whole) + 1, len(whole) + len(config.SB_EXAMPLE) * 2 + 1)
        assert dense_run(v.VucError("x"), dense_reads[:-1]) == (None, 1, True)
        ended, entries, printed = dense_run(v.VucError("x"), dense_reads)
        assert isinstance(ended, SystemExit) and str(len(dense_reads)) in cast(str, ended.code)
        assert entries == 0 and not printed
        with mock.patch.object(ScanDrive, "pages", 0):
            ended, entries, printed = dense_run()
        assert (
            isinstance(ended, SystemExit)
            and ended.code
            and entries == 0
            and not printed
        )
        for failure in (v.sgio.SgioError("host_status=0x04"), v.VucNoRegisters("x"), OSError("x")):
            ended, entries, printed = dense_run(failure)
            assert (
                isinstance(ended, SystemExit)
                and "ce{} b{}".format(*config.SB_EXAMPLE[1]) in cast(str, ended.code)
            )
            assert entries == 3 and not printed
        ended, entries, printed = dense_run(ValueError("x"))
        assert isinstance(ended, ValueError) and entries == 3 and not printed
        # a failed dense save ends the run and the previous save stays whole
        replace = os.replace
        saves = iter((replace, mock.Mock(side_effect=OSError("x"))))
        with mock.patch.object(
            os,
            "replace",
            lambda *a: next(saves)(*a) if a[1] == dpath else replace(*a),
        ):
            ended, entries, printed = dense_run(ValueError("x"))
        assert isinstance(ended, OSError) and entries == 2 and not printed
        # a failed page write ends the run and marks the result cut
        os.remove(result)
        os.remove(dpath)
        ScanDrive.page, ScanDrive.failure = b"\x01" * 16384, None
        limit = resource.getrlimit(resource.RLIMIT_FSIZE)
        resource.setrlimit(resource.RLIMIT_FSIZE, (16000, limit[1]))
        try:
            M.main()
        except OSError as e:
            assert e.errno == errno.EFBIG, e
        else:
            raise AssertionError("a failed page write was swallowed")
        finally:
            resource.setrlimit(resource.RLIMIT_FSIZE, limit)
        assert json.load(open(result))["complete"] is False
        # a permissive umask and an open directory still give mode 700 and owner-only outputs
        opened = os.path.join(tmp, "opened")
        os.mkdir(opened)
        os.umask(0o002)
        os.chmod(opened, 0o775)
        with mock.patch.dict(os.environ, S11_OUTPUT=opened):
            M.main()
        assert os.stat(opened).st_mode & 0o777 == 0o700
        assert f"ftlx-ce{M.FTL_TEST_EXAMPLE[0][0]}-b{M.FTL_TEST_EXAMPLE[0][1]}-p0-pslc0-ecc1.bin" in os.listdir(opened)
        assert all(entry.stat().st_mode & 0o777 == 0o600 for entry in os.scandir(opened))
    print("selftest OK")


if __name__ == "__main__":
    selftest()

#!/usr/bin/env python3
from __future__ import annotations

import fcntl
import hashlib
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from typing import cast
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402
import s11vuc  # noqa: E402
import sgio  # noqa: E402


def selftest_short_transfer(failed: list[sgio.Result], plain: tuple[sgio.Result, ...]) -> None:
    """Short transfer through the real execute(). A failed CHECK CONDITION gives VucError, any other reply SgioError. Both quote the sense."""
    drv = s11vuc.Drive.__new__(s11vuc.Drive)
    drv._journal_line = lambda text: None
    drv.d = sgio.SgDevice.__new__(sgio.SgDevice)
    drv.d.fd, drv.d.timeout_ms = None, 0

    def read(reply: sgio.Result, resid: int) -> tuple[bytes | None, sgio.AtaRegisters | None]:
        def ioctl(fd: int | None, request: int, header: sgio._sg_io_hdr) -> None:
            sgio.ctypes.memmove(header.sbp, reply.sense, len(reply.sense))
            header.status, header.driver_status = reply.scsi_status, reply.driver_status
            header.sb_len_wr, header.resid = len(reply.sense), resid

        with mock.patch.object(sgio.fcntl, "ioctl", ioctl):
            return drv._ata("x", s11vuc.CMD_READ, data_in=s11vuc.SECTOR)

    good_status = sgio.Result(0, failed[-1].sense, b"", 0, 0)  # rom.py rejects only a CHECK CONDITION
    for error, replies in ((s11vuc.VucError, failed), (sgio.SgioError, (*plain, good_status))):
        for r in replies:
            try:
                read(r, s11vuc.SECTOR // 2)
            except error as e:
                assert r.sense.hex() in str(e), e
                continue
            raise AssertionError(f"short transfer accepted: {r.sense.hex()}")
    for r in plain:
        assert read(r, 0)[0] == bytes(s11vuc.SECTOR), r.sense.hex()


def selftest_reply_log(drv: s11vuc.Drive, failed: sgio.Result, good: sgio.Result) -> None:
    """Every read leaves a REPLY line with sense, registers and a buffer summary. A good non-data command leaves none, a good DLMC one with registers."""
    lines: list[str] = []
    drv._journal_line = lines.append
    drv.d.r = failed
    try:
        drv._ata("x", s11vuc.CMD_READ, data_in=s11vuc.SECTOR)
    except s11vuc.VucError:
        pass
    else:
        raise AssertionError("failed read accepted")
    digest = hashlib.blake2b(failed.data, digest_size=16).hexdigest()
    assert len(lines) == 2 and lines[0].startswith("x CDB="), lines
    reply_parts = [
        "REPLY x ",
        f"sense={failed.sense.hex()}",
        "'status': 81",
        "'error': 4",
        f"data_len={s11vuc.SECTOR} nonzero=100",
        f"blake2b={digest}",
    ]
    for part in reply_parts:
        assert part in lines[1], (part, lines[1])
    drv.d.r = good
    drv._ata("x", s11vuc.CMD_READ, data_in=s11vuc.SECTOR)
    assert len(lines) == 4 and "nonzero=0 " in lines[3], lines
    drv._ata("x", s11vuc.CMD_STANDBY)
    assert len(lines) == 5, lines
    drv._ata("x", s11vuc.CMD_DLMC, feature=3, data_out=bytes(s11vuc.SECTOR))
    assert len(lines) == 7 and lines[6].startswith("REPLY x ") and "'count': 8" in lines[6], lines
    drv.d.r = failed
    try:
        drv._ata("x", s11vuc.CMD_STANDBY)
    except s11vuc.VucError:
        assert len(lines) == 9 and "REPLY x " in lines[8], lines
        return
    raise AssertionError("failed non-data command accepted")


def selftest_execute_error(drv: s11vuc.Drive) -> None:
    """An execute() exception on a read or a DLMC segment is journaled with class and text and propagates unchanged."""
    class Raising:
        e: Exception

        def execute(self, *a: object, **k: object) -> sgio.Result:
            raise self.e

    saved, drv.d = drv.d, Raising()
    lines: list[str] = []
    drv._journal_line = lines.append
    calls: list[Callable[[], object]] = [
        lambda: drv._ata("x", s11vuc.CMD_READ, data_in=s11vuc.SECTOR),
        lambda: drv._ata("DLMC seg 0/1", s11vuc.CMD_DLMC, feature=3, data_out=bytes(s11vuc.SECTOR)),
    ]
    for e in (sgio.SgioError("host_status=0x03"), TimeoutError("timed out")):
        for call in calls:
            lines.clear()
            drv.d.e = e
            try:
                call()
            except type(e) as got:
                assert got is e, got
            else:
                raise AssertionError("execute() error swallowed")
            assert (
                len(lines) == 2
                and lines[1].endswith(f"{type(e).__name__}: {e}")
                and lines[1].startswith("ERROR ")
            ), lines
    drv.d = saved


def selftest_page_address(drv: s11vuc.Drive, failed: sgio.Result, good: sgio.Result) -> None:
    """Every REPLY line of a page read names that page, on success and on failure. Later commands name no page."""
    lines: list[str] = []
    drv._journal_line = lines.append
    si = dict(ce_bitmap=0b1001, blocks_per_die=2192, pages_per_block=1000, sectors_per_page=8)
    pages = ((drv.read_page, (0, 1, 2), " ce=0 ce_addr=0 block=1 page=2 "),
             (drv.read_meta, (1, 2000, 999), " ce=1 ce_addr=3 block=2000 page=999 "))
    for r in (good, failed):
        drv.d.r = r
        for read, where, address in pages:
            lines.clear()
            try:
                read(si, *where)
            except s11vuc.VucError:
                assert r is failed, r.sense.hex()
            else:
                assert r is good, "failed read accepted"
            replies = [line for line in lines if line.startswith("REPLY ")]
            assert len(replies) == 1 and address in replies[0], lines
    lines.clear()
    try:
        drv._ata("x", s11vuc.CMD_READ, data_in=s11vuc.SECTOR)
    except s11vuc.VucError:
        assert "block=" not in lines[-1], lines
        return
    raise AssertionError("failed read accepted")


def selftest_replies() -> None:
    def fixed(key: int, asc: int, ascq: int, regs: bytes = bytes(4), valid: bool = True) -> bytes:
        return bytes([0xF0 if valid else 0x70, 0, key]) + regs + bytes([10, 0, 0x34, 0x56, 0x78, asc, ascq, 0, 0, 0, 0])

    def descriptor(key: int, asc: int, ascq: int, error: int, status: int) -> bytes:
        return bytes([0x72, key, asc, ascq, 0, 0, 0, 14, 9, 12, 0, error] + [0] * 8 + [0x40, status])

    def reply(sense: bytes, status: int = 0x02, data: bytes = bytes(s11vuc.SECTOR)) -> sgio.Result:
        return sgio.Result(status, sense, data, 0, 8 if status else 0)

    def sysinfo_reply(**fields: int) -> sgio.Result:
        zero = dict(zip(s11vuc.SYSINFO_FIELDS, s11vuc.SYSINFO.unpack(bytes(s11vuc.SYSINFO.size))))
        return reply(b"", 0, s11vuc.SYSINFO.pack(*{**zero, **fields}.values()))

    class Device:
        r: sgio.Result

        def execute(self, *a: object, **k: object) -> sgio.Result:
            return self.r

    drv = s11vuc.Drive.__new__(s11vuc.Drive)
    drv.d, drv._journal_line = Device(), lambda text: None
    good = reply(fixed(1, 0, 0x1D, bytes([0, 0x50, 0x40, 8])))
    assert s11vuc.reply_registers("x", good) == dict(error=0, status=0x50, device=0x40, count=8,
                                                     lba_low=0x34, lba_mid=0x56, lba_high=0x78)
    plain = (
        reply(fixed(1, 0, 0x1D)),
        reply(fixed(0, 0, 0)),
        reply(descriptor(1, 0, 0x1D, 0, 0x50)),
        reply(b"", 0),
    )
    for r in plain:
        assert not r.failed(), r.sense.hex()
        s11vuc.reply_registers("x", r)
    drv.d.r = good
    assert drv._ata("x", s11vuc.CMD_READ, data_in=s11vuc.SECTOR)[0] == bytes(s11vuc.SECTOR)
    call: Callable[[], object]
    for fields in (dict(), dict(ce_count=3, vuc_mode=3), dict(blocks_per_die=2192, vuc_mode=3)):
        drv.d.r = sysinfo_reply(**fields)
        assert (
            s11vuc.parse_sysinfo(drv.vuc(0x13, s11vuc.SYSINFO.size))["vuc_mode"]
            == fields.get("vuc_mode", 0)
        )  # the sysinfo op reads this way
        for call in (drv.sysinfo, drv.unlock):
            try:
                call()
            except s11vuc.VucError as e:
                assert "zero geometry" in str(e), e
                continue
            raise AssertionError(f"zero geometry accepted: {fields}")
    for mode in (0, 3, 4):
        drv.d.r = sysinfo_reply(ce_count=3, blocks_per_die=2192, vuc_mode=mode)
        assert drv.sysinfo()["ce_count"] == 3 and drv.unlock() == mode
    bad = (reply(fixed(0x0B, 0, 0, bytes([0x04, 0x51, 0x40, 0]))),  # ABRT
           reply(fixed(3, 0x11, 4, bytes([0x40, 0x51, 0x40, 0]))),  # UNC
           reply(fixed(5, 0x24, 0, valid=False)),
           reply(fixed(1, 0x11, 0)),
           reply(descriptor(0x0B, 0, 0, 0x04, 0x51)),
           reply(bytes([0x70, 0, 0, 0])),  # too short to hold ASC
           reply(bytes(18)),  # unknown format
           reply(b""))
    calls = [
        lambda: drv._ata("x", s11vuc.CMD_READ, data_in=s11vuc.SECTOR),
        lambda: drv._ata("x", 0x92, data_out=bytes(s11vuc.SECTOR)),
    ]
    for r in bad:
        assert r.failed() and r.data == bytes(s11vuc.SECTOR), r.sense.hex()
        drv.d.r = r
        for call in calls:
            try:
                call()
            except s11vuc.VucError:
                continue
            raise AssertionError(f"accepted {r.sense.hex()}")
    assert (
        cast(sgio.AtaRegisters, bad[0].ata_registers())["error"] == 0x04
        and bad[2].ata_registers() is None
    )
    # a failed reply without registers (libata EH after a hang) is VucNoRegisters, one with registers is not
    hung = reply(bytes.fromhex("70000b000000000a00000000000000000000"))
    for r in (hung, *bad):
        try:
            s11vuc.reply_registers("x", r)
        except s11vuc.VucError as e:
            assert (
                isinstance(e, s11vuc.VucNoRegisters)
                == (r.ata_registers() is None)
            ), r.sense.hex()
            continue
        raise AssertionError(f"accepted {r.sense.hex()}")
    assert hung.ata_registers() is None and bad[0].ata_registers()
    selftest_short_transfer(
        [*(r for r in bad if r.sense), reply(descriptor(1, 0, 0x1D, 0x04, 0x51))],
        plain,
    )
    selftest_reply_log(
        drv,
        reply(
            fixed(0x0B, 0, 0, bytes([0x04, 0x51, 0x40, 0])),
            data=b"\x5a" * 100 + bytes(s11vuc.SECTOR - 100),
        ),
        good,
    )
    selftest_page_address(drv, reply(fixed(0x0B, 0, 0, bytes([0x04, 0x51, 0x40, 0]))), good)
    selftest_execute_error(drv)
    # ERR in the registers fails a reply even when its sense says success
    try:
        s11vuc.reply_registers("x", reply(descriptor(1, 0, 0x1D, 0x04, 0x51)))
    except s11vuc.VucError:
        return
    raise AssertionError("ERR in the registers was accepted")


def selftest_lock(tmp: str) -> None:
    """Two openers of one node exclude each other across S11_OUTPUT values. The lock outlasts a short LOCK_SH."""
    node = os.path.join(tmp, "node")
    open(node, "xb").close()
    with (
        mock.patch.object(s11vuc, "target", lambda: (node, "x")),
        mock.patch.dict(os.environ, S11_OUTPUT=os.path.join(tmp, "a")),
    ):
        with s11vuc.Drive():
            with (
                mock.patch.dict(os.environ, S11_OUTPUT=os.path.join(tmp, "b")),
                mock.patch.object(sgio, "LOCK_WAIT_S", 0),
            ):
                try:
                    s11vuc.Drive()
                except sgio.SgioError as e:
                    assert "busy" in str(e), e
                else:
                    raise AssertionError("second Drive took the lock")
        with open(node) as udev, mock.patch.object(sgio.time, "sleep", lambda _: udev.close()):
            fcntl.flock(udev, fcntl.LOCK_SH | fcntl.LOCK_NB)  # non-blocking: a lock left behind fails here, without a hang
            s11vuc.Drive().close()


def selftest_output_modes(tmp: str) -> None:
    """Under a permissive umask a page read gives mode 700 and owner-only files, in a new directory and in one left open."""
    node = os.path.join(tmp, "page-node")
    open(node, "xb").close()

    def read_page(self: s11vuc.Drive, *_: object) -> tuple[bytes, bytes]:
        self._journal_line("x")
        return b"d", b"m"

    opened = os.path.join(tmp, "opened")
    os.mkdir(opened)
    os.chmod(opened, 0o775)
    previous = os.umask(0o002)
    try:
        for out in (os.path.join(tmp, "new"), opened):
            with (
                mock.patch.object(s11vuc, "target", lambda: (node, "x")),
                mock.patch.dict(os.environ, S11_OUTPUT=out),
                mock.patch.object(s11vuc.Drive, "sysinfo", lambda self: {}),
                mock.patch.object(s11vuc.Drive, "read_page", read_page),
                mock.patch.object(sys, "argv", ["s11vuc.py", "page", "0", "1", "2"]),
            ):
                assert s11vuc._main() == 0
            assert os.stat(out).st_mode & 0o777 == 0o700, out
            files = list(os.scandir(out))
            assert len(files) == 2 and all(f.stat().st_mode & 0o777 == 0o600 for f in files), files
            os.umask(0o002)
        # a shared output directory stops the CLI before it opens the drive
        shared = os.path.join(tmp, "shared")
        os.mkdir(shared)
        os.chmod(shared, 0o1777)
        with (
            mock.patch.object(
                s11vuc,
                "target",
                mock.Mock(side_effect=AssertionError("drive reached")),
            ),
            mock.patch.dict(os.environ, S11_OUTPUT=shared),
            mock.patch.object(sys, "argv", ["s11vuc.py", "page", "0", "1", "2"]),
        ):
            try:
                s11vuc._main()
            except SystemExit as e:
                assert "shared directory" in str(e), e
            else:
                raise AssertionError("the CLI took a shared S11_OUTPUT")
        assert os.stat(shared).st_mode & 0o7777 == 0o1777
    finally:
        os.umask(previous)


def selftest_page_names(tmp: str) -> None:
    """Page reads in the same second, with and without flags, each keep their own file. The flags are in the name."""
    node = os.path.join(tmp, "names-node")
    open(node, "xb").close()
    out = os.path.join(tmp, "names")
    calls: list[tuple[bool, bool]] = []

    def read_page(
        self: s11vuc.Drive,
        si: s11vuc.SysInfo,
        ce: int,
        blk: int,
        pg: int,
        pslc: bool,
        no_ecc: bool,
    ) -> tuple[bytes, bytes]:
        self._journal_line("x")
        calls.append((pslc, no_ecc))
        return bytes([len(calls)]), b"m"

    runs: tuple[list[str], ...] = ([], [], ["pslc", "noecc"], ["noecc", "pslc"], ["noecc"])
    with (
        mock.patch.object(s11vuc, "target", lambda: (node, "x")),
        mock.patch.dict(os.environ, S11_OUTPUT=out),
        mock.patch.object(s11vuc.Drive, "sysinfo", lambda self: {}),
        mock.patch.object(s11vuc.Drive, "read_page", read_page),
        mock.patch("time.strftime", lambda fmt, *_: "T"),
    ):
        for flags in runs:
            with mock.patch.object(sys, "argv", ["s11vuc.py", "page", "0", "1", "2", *flags]):
                assert s11vuc._main() == 0
    assert calls == [
        (False, False),
        (False, False),
        (True, True),
        (True, True),
        (False, True),
    ], calls
    expect = {"page-ce0-b1-p2-T.bin": 1, "page-ce0-b1-p2-T-1.bin": 2, "page-ce0-b1-p2-pslc-noecc-T.bin": 3,
              "page-ce0-b1-p2-pslc-noecc-T-1.bin": 4, "page-ce0-b1-p2-noecc-T.bin": 5}
    for name, first in expect.items():
        assert open(os.path.join(out, name), "rb").read() == bytes([first]) + b"m", name


def selftest_parse_args() -> None:
    """Each usage line form parses to the numbers, file and flags its command uses."""
    cases = [
        ("identify", [], set()),
        ("sysinfo", [], set()),
        ("unlock", [], set()),
        ("flashid", [], set()),
        ("peek 0x400", [0x400], set()),
        ("peek 0x400 0o10", [0x400, 8], set()),
        ("sram 0x2000 0b11", [0x2000, 3], set()),
        ("crc 16 0x10", [16, 16], set()),
        ("blockmap 010", [10], set()),
        ("page 0 1 0x2", [0, 1, 2], set()),
        ("page 0 1 2 noecc", [0, 1, 2], {"noecc"}),
        ("page 0 1 2 noecc pslc", [0, 1, 2], {"pslc", "noecc"}),
        ("page 0 1 2 pslc noecc", [0, 1, 2], {"pslc", "noecc"}),
        ("scan-meta", [], set()),
        ("scan-meta 7", [7], set()),
        ("scan-meta pslc", [], {"pslc"}),
        ("scan-meta 0x7 pslc", [7], {"pslc"}),
        ("load-burner", [], set()),
        ("load-burner fw.BIN", ["fw.BIN"], set()),
    ]
    for line, args, flags in cases:
        assert s11vuc.parse_args(line.split()) == (line.split()[0], args, flags), line


def selftest_optimize() -> None:
    """-O strips the asserts, so the module exits at import, before it parses an argument or opens a device."""
    env = {**os.environ, "S11_PORT": "/nonexistent/s11-port"}
    p = subprocess.run([sys.executable, "-O", "-I", "-B", s11vuc.__file__, "selftest"], env=env,
                       capture_output=True, text=True)
    refusal = "s11vuc.py: the safety checks are asserts and -O removes them, run without -O\n"
    assert (p.returncode, p.stderr) == (1, refusal), (p.returncode, p.stdout, p.stderr)


def selftest() -> None:
    refused_vucs = [
        ("w", 0x20),
        ("w", 0x22),
        ("w", 0x26),
        ("w", 0x08),
        ("w", 0x82),
        ("w", 0x41),
        ("w", 0x60),
        ("w", 0x01),
        ("r", 0x20),
        ("w", 0x10),
        ("w", 0x99),
        ("r", 0x99),
    ]
    for d, f in refused_vucs:
        try:
            s11vuc.check(d, f)
        except s11vuc.SafetyViolation:
            continue
        raise AssertionError(f"{d} 0x{f:02X} was admitted")
    assert not (set(s11vuc.READ_OK) | set(s11vuc.WRITE_RAM_OK)) & set(s11vuc.DENY)
    s11vuc.check("r", 0x10)
    s11vuc.check("w", 0x40)
    c = s11vuc.pt16(0xE0, count=0x6F, lba=0xFAEFFE)
    assert (c[8], c[10], c[12], c[6], c[14]) == (0xFE, 0xEF, 0xFA, 0x6F, 0xE0), c.hex()
    assert config.model_accepted("SATAFIRM   S11") and config.model_accepted("SATABURN SB")
    assert not config.model_accepted("ST4000VN006-3CW1")
    selftest_parse_args()
    selftest_optimize()
    selftest_replies()
    with tempfile.TemporaryDirectory() as tmp:
        s11vuc.refuse_existing(tmp, "a.bin", "b-*.bin")
        open(os.path.join(tmp, "b-1.bin"), "xb").close()
        s11vuc.refuse_existing(tmp, "a.bin", "c-*.bin")
        try:
            s11vuc.refuse_existing(tmp, "a.bin", "b-*.bin")
        except SystemExit as e:
            assert "b-1.bin" in str(e), e
        else:
            raise AssertionError("existing output accepted")
        selftest_lock(tmp)
        selftest_output_modes(tmp)
        selftest_page_names(tmp)
    print("selftest OK")


if __name__ == "__main__":
    selftest()

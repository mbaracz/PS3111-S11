#!/usr/bin/env python3
from __future__ import annotations

import errno
import hashlib
import os
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import ExitStack
from types import SimpleNamespace
from typing import NamedTuple
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rig"))
import rig_corsair as rig  # noqa: E402
import s11fw  # noqa: E402
import s11reflash  # noqa: E402
import s11vuc as v  # noqa: E402

# ATA values rather than s11vuc's constants, so a wrong constant there fails too
SECTOR = 512
DOWNLOAD_MICROCODE = 0x92
IDENTIFY_DEVICE = 0xEC
# a decrypted section: code, a 4 B pad and the CRC-32 of the code that s11fw.section_ok() checks
CODE = b"code"
SECTION = CODE + bytes(4) + s11fw.crc32_phison(CODE, s11fw.SECTION_SEED).to_bytes(4, "little")


def selftest() -> None:
    brand = "AnyBrandModel 120GB SSD"
    # mode variants or prefixes in S11_MODELS must not become a mode a reflash accepts
    with mock.patch.dict(os.environ, S11_MODELS=f"{brand},SATAFIRM   S11 X,PS3111 X,SATAFIRM"):
        expected_modes = [
            ("PS3111", "rom"),
            ("SATABURN   SB", "burner"),
            ("SATABURN SB", "burner"),
            ("SATAFIRM   S11", "satafirm"),
            ("SATAFIRM S11", "satafirm"),
            ("SATAFIRM  S11", "satafirm"),
            (brand, "normal"),
            (brand[:16], "normal"),
        ]
        for model, mode in expected_modes:
            assert rig.mode_of(model) == mode, model
        for model in ("SATAFIRM   S11 X", "SATAFIRM", "PS3111 X", "SATABURN", "Other Brand"):
            assert rig.mode_of(model) not in s11reflash.MODES, model
    assert set(s11reflash.INSTALL_OK) == set(s11reflash.MODES)
    for install, modes in ((0x00, s11reflash.MODES), (0xDC, ("normal",)), (0xDD, ())):
        with image_header(install):
            for mode in s11reflash.MODES:
                try:
                    s11reflash.validate_image(b"", mode)
                except SystemExit:
                    assert mode not in modes, (install, mode)
                else:
                    assert mode in modes, (install, mode)
    selftest_reflash()
    print("selftest OK")


def image_header(
    install: int,
    burner_parts: tuple[bytes | None, ...] = (SECTION, None),
    normal_parts: tuple[bytes | None, ...] = (SECTION, None),
) -> ExitStack:
    """Stand-ins for the s11fw parsers. They give a normal image with this install type and these decrypted parts.

    A part is None where the seed table has no section.
    """
    stack = ExitStack()
    stack.enter_context(
        mock.patch.object(
            s11fw,
            "parse_firmware",
            lambda _: (dict(install=install, fw_type=s11reflash.FW_TYPE_NORMAL, eng=0), b"", b""),
        ),
    )
    stack.enter_context(
        mock.patch.object(s11fw, "decrypt_burner", lambda _: ([], list(burner_parts))),
    )
    stack.enter_context(
        mock.patch.object(s11fw, "decrypt_normal", lambda _: ([], list(normal_parts), None)),
    )
    return stack


class Summary(NamedTuple):
    last_count: int | None
    other_counts: int
    successful_replies: int
    identify_answered: int


class Fault(NamedTuple):
    identify_fails: set[int]
    dlmc_replies: dict[int, v.sgio.Result | Exception]
    raises: type[BaseException] | None
    identify_at: tuple[int, ...]
    summary: Summary
    identify_replies: dict[int, v.sgio.Result | Exception] = {}


class Dlmc(NamedTuple):
    command: int
    feature: int
    count: int
    lba: int
    data: bytes


def selftest_reflash() -> None:
    """SATAFIRM reflash against a fake device: each DLMC, segment replies, the IDENTIFY series, failed segments,
    the end summary and the checkpoints every 256 segments.

    A fake clock, advanced by sleep and by hung IDENTIFYs, checks the send times and the interval in the label.
    """

    def ata_text(s: str, n: int) -> bytes:
        s = s.ljust(n).encode()
        return b"".join(s[i:i + 2][::-1] for i in range(0, n, 2))  # type: ignore[misc]

    def sense(error: int = 0, status: int = 0x50, device: int = 0x40, count: int = 2) -> bytes:
        return bytes([0xF0, 0, 1, error, status, device, count, 10, 0, 0, 0, 0, 0, 0x1D, 0, 0, 0, 0])

    def make_image(count: int) -> bytes:
        # numbered, asymmetric segments that end in a nonzero byte, so a wrong, reversed or zero-padded one shows
        pattern = bytes(k % 255 + 1 for k in range(2, SECTOR))
        return b"".join(n.to_bytes(2, "big") + pattern for n in range(count))

    def segment_dlmcs(firmware: bytes, sent: int) -> list[Dlmc]:
        """The DLMCs of the first sent segments: mode 3, one sector, the offset in sectors in LBA bits 8 to 23."""
        segments = [firmware[n * SECTOR:(n + 1) * SECTOR] for n in range(sent)]
        return [
            Dlmc(command=DOWNLOAD_MICROCODE, feature=3, count=1, lba=n << 8, data=segment)
            for n, segment in enumerate(segments)
        ]

    idf = bytearray(SECTOR)
    idf[20:40] = ata_text("SN1", 20)
    idf[46:54] = ata_text("SBFM71W2", 8)
    idf[54:94] = ata_text("SATAFIRM   S11", 40)
    good = v.sgio.Result(2, sense(), b"", 0, 8)
    err = v.sgio.Result(2, sense(error=0x04, status=0x51, count=1), b"", 0, 8)  # ABRT with ERR and count 1, a VucError
    odd = v.sgio.Result(2, sense(count=1), b"", 0, 8)  # a good reply with count 1
    bare = v.sgio.Result(0, b"", b"", 0, 0)  # a good reply without registers
    answer = v.sgio.Result(0, b"", bytes(idf), 0, 0)

    class Clock:
        def __init__(self, now: float) -> None:
            self.now = now

        def sleep(self, seconds: float) -> None:
            self.now += seconds

    clock = Clock(1000.0)
    HANG_S = 15  # SG_IO timeout of a hung IDENTIFY

    def clocks() -> ExitStack:
        """time.sleep and time.monotonic on the fake clock. time.time runs 1.8e9 s ahead, so a wall-clock call shows."""
        stack = ExitStack()
        stack.enter_context(mock.patch.object(time, "sleep", clock.sleep))
        stack.enter_context(mock.patch.object(time, "monotonic", lambda: clock.now))
        stack.enter_context(mock.patch.object(time, "time", lambda: clock.now + 1.8e9))
        return stack

    # stands in for SgDevice. An IDENTIFY in identify_fails hangs until the SG_IO timeout.
    class Device:
        def __init__(
            self,
            identify_fails: set[int],
            dlmc_replies: dict[int, v.sgio.Result | Exception],
            identify_replies: dict[int, v.sgio.Result | Exception],
        ) -> None:
            self.identify_fails = identify_fails
            self.dlmc_replies = dlmc_replies
            self.identify_replies = identify_replies
            self.identifies = 0
            self.dlmcs = 0
            self.received: list[Dlmc] = []
            self.at: list[float] = []

        def execute(
            self,
            cdb: bytes,
            direction: int,
            data: bytes = b"",
            in_len: int = 0,
        ) -> v.sgio.Result:
            if cdb[14] != IDENTIFY_DEVICE:
                assert cdb[1] == 0x0A, cdb.hex()  # SAT protocol 5, PIO data-out
                assert cdb[2] == 0x26, cdb.hex()  # CK_COND, T_DIR to the drive, BYT_BLOK, T_LENGTH in Count
                assert direction == -2, direction  # SG_DXFER_TO_DEV
                assert cdb[13] == 0, cdb.hex()  # DOWNLOAD MICROCODE uses no DEVICE bits
                self.dlmcs += 1
                clock.now += 1  # each segment takes time, so the start of the send differs from its end
                self.last_dlmc = clock.now
                lba = bytes([cdb[8], cdb[10], cdb[12], cdb[7], cdb[9], cdb[11]])  # LBA bytes 0 to 5 in SAT order
                self.received.append(Dlmc(
                    command=cdb[14],
                    feature=int.from_bytes(cdb[3:5], "big"),
                    count=int.from_bytes(cdb[5:7], "big"),
                    lba=int.from_bytes(lba, "little"),
                    data=data,
                ))
                reply = self.dlmc_replies.get(self.dlmcs, good)
                if isinstance(reply, Exception):
                    raise reply
                return reply
            assert in_len == SECTOR, in_len
            self.identifies += 1
            self.at.append(clock.now)
            if self.identifies in self.identify_fails:
                clock.now += HANG_S
                raise v.sgio.SgioError("host_status=0x03")
            reply = self.identify_replies.get(self.identifies, answer)
            if isinstance(reply, Exception):
                raise reply
            return reply

        def close(self) -> None:
            pass

    data = make_image(3)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "fw.bin")
        open(path, "xb").write(data)
        args = SimpleNamespace(firmware=path, expect_serial="SN1", expect_mode="satafirm",
                               sha256=hashlib.sha256(data).hexdigest(), confirm=True)
        # IDENTIFY 1 is the identity check, 3 the one at 10 s. Each hang pushes the next one later.
        faults = [
            Fault(
                identify_fails={3}, dlmc_replies={},
                raises=None, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=2, other_counts=0, successful_replies=3, identify_answered=3)),
            Fault(
                identify_fails={2, 3, 4, 5}, dlmc_replies={},
                raises=SystemExit, identify_at=(2, 2 + HANG_S, 2 + 2 * HANG_S, 60),
                summary=Summary(last_count=2, other_counts=0, successful_replies=3, identify_answered=0)),
            Fault(
                identify_fails=set(), dlmc_replies={2: v.sgio.SgioError("host_status=0x03")},
                raises=v.sgio.SgioError, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=2, other_counts=0, successful_replies=1, identify_answered=4)),
            Fault(
                identify_fails=set(), dlmc_replies={2: err},
                raises=v.VucError, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=2, other_counts=0, successful_replies=1, identify_answered=4)),
            Fault(
                identify_fails=set(), dlmc_replies={2: odd},
                raises=None, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=2, other_counts=1, successful_replies=3, identify_answered=4)),
            Fault(
                identify_fails=set(), dlmc_replies={3: bare},
                raises=None, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=None, other_counts=3, successful_replies=3, identify_answered=4)),
            Fault(
                identify_fails=set(), dlmc_replies={1: err},
                raises=v.VucError, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=None, other_counts=0, successful_replies=0, identify_answered=4)),
            Fault(
                identify_fails={2, 3, 4}, dlmc_replies={},
                raises=None, identify_at=(2, 2 + HANG_S, 2 + 2 * HANG_S, 60),
                summary=Summary(last_count=2, other_counts=0, successful_replies=3, identify_answered=1)),
            Fault(
                identify_fails=set(), identify_replies={3: err}, dlmc_replies={},
                raises=None, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=2, other_counts=0, successful_replies=3, identify_answered=3)),
            Fault(
                identify_fails=set(), identify_replies={3: OSError(errno.EIO, "Input/output error")}, dlmc_replies={},
                raises=None, identify_at=s11reflash.POST_CHECK_S,
                summary=Summary(last_count=2, other_counts=0, successful_replies=3, identify_answered=3)),
        ]
        for fault in faults:
            failing = fault.raises in (v.VucError, v.sgio.SgioError)
            sent = min(fault.dlmc_replies) if failing else 3
            drv = v.Drive.__new__(v.Drive)
            drv.d = Device(fault.identify_fails, fault.dlmc_replies, fault.identify_replies)
            drv._journal = None
            lines: list[str] = []
            drv._journal_line = lines.append
            synced: list[tuple[int, int]] = []
            drv.journal_sync = lambda: synced.append((drv.d.dlmcs, drv.d.identifies))
            with (
                image_header(0x00),
                mock.patch.object(v, "Drive", lambda: drv),
                clocks(),
                mock.patch("builtins.print") as printed,
                mock.patch.object(v, "identity", wraps=v.identity) as identity,
            ):
                try:
                    s11reflash.reflash(args)
                except (SystemExit, v.VucError, v.sgio.SgioError) as e:
                    assert type(e) is fault.raises, e
                    assert fault.raises is not SystemExit or "no IDENTIFY answered" in str(e), e
                else:
                    assert fault.raises is None, "a run that should fail ended cleanly"
            assert drv.d.dlmcs == sent, drv.d.dlmcs
            assert drv.d.received == segment_dlmcs(data, sent), drv.d.received
            assert synced[-2:] == [(sent, 5), (sent, 5)], synced  # after the series, then close
            replies = [line for line in lines if line.startswith("REPLY DLMC seg ")]
            assert failing or (
                len(replies) == 3
                and sum("'count': 2" in line for line in replies) == 3 - len(fault.dlmc_replies)
            ), lines
            assert fault.dlmc_replies.get(2) is not err or (
                replies[-1].startswith("REPLY DLMC seg 1/3 ")
                and "'count': 1" in replies[-1]
            ), replies
            failed_at = [
                n
                for n, line in enumerate(lines)
                if line.startswith(f"DLMC seg {sent - 1}/3 failed")
            ]
            assert len(failed_at) == failing, lines
            series_at = [n for n, line in enumerate(lines) if " s after DLMC (measured " in line]
            # journaled before the series, so a hung IDENTIFY cannot hide which segment failed
            assert all(
                failure < series
                for failure in failed_at
                for series in series_at
            ), lines
            text = (
                f"last successful segment reply count {fault.summary.last_count}, {fault.summary.other_counts} of "
                f"{fault.summary.successful_replies} successful segment replies with another count or no registers, "
                f"{fault.summary.identify_answered} of {len(s11reflash.POST_CHECK_S)} IDENTIFY answered"
            )
            assert (
                [line for line in lines if line.startswith("reflash end: ")]
                == [f"reflash end: {text}"]
            ), lines
            said = [c.args[0] for c in printed.call_args_list]
            assert f"{text}. The drive stays powered, see the DLMC REPLY lines in the journal" in said, said
            failed_shown = [
                n
                for n, s in enumerate(said)
                if s.startswith(f"segment {sent - 1}/3 failed: ")
            ]
            series_shown = [n for n, s in enumerate(said) if s.startswith("IDENTIFY ")]
            assert len(failed_shown) == failing, said
            assert all(
                failure < series
                for failure in failed_shown
                for series in series_shown
            ), said
            assert any("cycle.py --target any --off-ms 3000" in s and "cycle_until()" in s for s in said), said
            assert drv.d.identifies == 1 + len(s11reflash.POST_CHECK_S), drv.d.identifies
            # a shorter data_in still asks the drive for a whole sector, so check the buffer that is parsed
            sizes = [len(c.args[0]) for c in identity.call_args_list]
            assert sizes == [SECTOR] * (1 + fault.summary.identify_answered), sizes
            assert (
                [t - drv.d.last_dlmc for t in drv.d.at[1:]]
                == list(fault.identify_at)
            ), (drv.d.at, drv.d.last_dlmc)
            failed = [
                f"IDENTIFY {at} s after DLMC (measured {t:.1f} s) failed"
                for at, t in zip(s11reflash.POST_CHECK_S, fault.identify_at)
            ]
            expected_failed = [
                failed[i - 2]
                for i in sorted({*fault.identify_fails, *fault.identify_replies})
            ]
            assert (
                [f for f in failed if any(line.startswith(f) for line in lines)]
                == expected_failed
            ), lines
            assert (
                [f for f in failed if any(s.startswith(f) for s in said)]
                == expected_failed
            ), said
            models = [s for s in said if s.endswith(": model='SATAFIRM   S11' fw='SBFM71W2'")]
            assert len(models) == fault.summary.identify_answered, said

        # 300 segments reach the second progress checkpoint, at segment 256
        long_data = make_image(300)
        long_path = os.path.join(tmp, "long.bin")
        open(long_path, "xb").write(long_data)
        long_args = SimpleNamespace(**vars(args))
        long_args.firmware = long_path
        long_args.sha256 = hashlib.sha256(long_data).hexdigest()
        drv = v.Drive.__new__(v.Drive)
        drv.d = Device(set(), {}, {})
        drv._journal = None
        drv._journal_line = [].append
        synced = []
        drv.journal_sync = lambda: synced.append((drv.d.dlmcs, drv.d.identifies))
        with (
            image_header(0x00),
            mock.patch.object(v, "Drive", lambda: drv),
            clocks(),
            mock.patch("builtins.print"),
            mock.patch.object(s11reflash.log, "info") as info,
        ):
            s11reflash.reflash(long_args)
        assert drv.d.received == segment_dlmcs(long_data, 300), "a DLMC with a wrong opcode, mode, count, LBA or data"
        progress = [
            c.args[0] % c.args[1:]
            for c in info.call_args_list
            if c.args[0].startswith("segment ")
        ]
        assert progress == ["segment 0/300 (0%) 1.0s", "segment 256/300 (85%) 257.0s"], progress
        send_seconds = [c.args[2] for c in info.call_args_list if c.args[0].startswith("sent ")]
        assert send_seconds == [300.0], send_seconds
        # the last one is Drive.close()
        assert synced == [(1, 1), (257, 1), (300, 1), (300, 5), (300, 5)], synced

        # every gate before the first DLMC refuses with nothing written to NAND
        good_args = vars(args)
        short = os.path.join(tmp, "short.bin")
        open(short, "xb").write(data[:-1])

        def header(**fields: int) -> ExitStack:
            stack = image_header(0x00)
            h = {**dict(install=0x00, fw_type=s11reflash.FW_TYPE_NORMAL, eng=0), **fields}
            stack.enter_context(mock.patch.object(s11fw, "parse_firmware", lambda _: (h, b"", b"")))
            return stack

        def bad_crc() -> ExitStack:
            stack = image_header(0x00)
            stack.enter_context(mock.patch.object(s11fw, "decrypt_burner", lambda _: ([], [b"x"])))
            stack.enter_context(mock.patch.object(s11fw, "section_ok", lambda part: False))
            return stack

        def malformed() -> ExitStack:
            stack = ExitStack()
            stack.enter_context(
                mock.patch.object(
                    s11fw,
                    "parse_firmware",
                    mock.Mock(side_effect=AssertionError("bad magic")),
                ),
            )
            return stack

        gates: list[tuple[dict[str, object], Callable[[], ExitStack], str]] = [
            (dict(expect_serial=""), header, "--expect-serial"),
            (dict(expect_serial="  "), header, "--expect-serial"),
            (dict(expect_mode=None), header, "--expect-mode"),
            (dict(expect_mode="rom"), header, "--expect-mode"),
            (dict(sha256=None), header, "--sha256"),
            (dict(confirm=False), header, "--confirm"),
            (dict(sha256="0" * 64), header, "image sha256"),
            (dict(firmware=short, sha256=hashlib.sha256(data[:-1]).hexdigest()), header, "not sector aligned"),
            ({}, lambda: image_header(0xDD), "install type 0xDD"),
            ({}, lambda: header(eng=1), "not a normal firmware image"),
            ({}, lambda: header(fw_type=s11reflash.FW_TYPE_NORMAL + 1), "not a normal firmware image"),
            ({}, lambda: image_header(0x00, burner_parts=(None,), normal_parts=(None,)), "has no section"),
            ({}, lambda: image_header(0x00, burner_parts=(None,)), "has no section"),
            ({}, lambda: image_header(0x00, normal_parts=(None,)), "has no section"),
            ({}, bad_crc, "section CRC mismatch"),
            ({}, malformed, "not a valid firmware image"),
            (dict(expect_serial="SN2"), header, "foreign drive"),
            (dict(expect_mode="normal"), header, "drive mode 'satafirm'"),
        ]
        for change, image, why in gates:
            drv = v.Drive.__new__(v.Drive)
            drv.d = Device(set(), {}, {})
            drv._journal = None
            drv._journal_line = [].append
            with (
                image(),
                mock.patch.object(v, "Drive", lambda: drv),
                mock.patch.dict(os.environ, {"S11_CONFIRM": ""}),
                clocks(),
            ):
                try:
                    s11reflash.reflash(SimpleNamespace(**{**good_args, **change}))
                except SystemExit as e:
                    assert why in str(e), (change, e)
                else:
                    raise AssertionError(f"{change} {why}: reflash went ahead")
            assert drv.d.dlmcs == 0, (change, why)
            assert (
                drv.d.identifies
                == (why in ("foreign drive", "drive mode 'satafirm'"))
            ), (change, why, drv.d.identifies)


if __name__ == "__main__":
    selftest()

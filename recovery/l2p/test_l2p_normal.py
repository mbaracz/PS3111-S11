#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import resource
import signal
import sys
import tempfile
import time
from collections.abc import Callable
from typing import Self, cast
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../common")
sys.path.insert(0, HERE + "/../rig")
sys.path.insert(0, HERE)
import config  # noqa: E402
import l2p_normal  # noqa: E402
import s11vuc as v  # noqa: E402


def selftest() -> None:
    script: list[str | Exception] = []
    seen = []
    reads = []
    events: dict[str, object] = {}
    clock: float = 0
    burner = "SATABURN   SB"
    brand = "AnyBrandModel 120GB SSD"
    rom = "PS3111"
    gone = v.SafetyViolation("no block device")
    back = [brand, "WRITE_REG mode=0x02", "JUMP"]
    start = (burner, brand, brand, rom)
    full = ["WRITE_REG mode=0x00", "JUMP", brand] + back + [rom]

    def fire(name: str) -> None:
        """Raise the exception set for this event, or send the signal set for it."""
        event = events.get(name)
        if isinstance(event, Exception):
            raise event
        if event:
            os.kill(os.getpid(), event)

    class FakeDrive:
        """One open takes one script entry: an exception is raised, a model is what IDENTIFY reports."""

        def __init__(self) -> None:
            step = script.pop(0) if len(script) > 1 else script[0]
            if isinstance(step, Exception):
                raise step
            self.model = step

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def identify(self) -> bytes:
            seen.append(self.model)
            text = self.model.ljust(40).encode()
            return bytes(54) + bytes(text[i ^ 1] for i in range(40)) + bytes(418)

        def _ata(self, what: str, *a: object, **k: object) -> None:
            if what != "APKEY":
                seen.append(what)
            if what == "JUMP":
                sleep(events.get("jump_s", 0))
            fire(what)

        def unlock(self) -> None:
            fire("unlock")

        def sysinfo(self) -> v.SysInfo:
            fire("sysinfo")
            return cast(
                v.SysInfo,
                dict(vuc_mode=3, ce_count=events.get("ce_count", 1), superblock_count=1),
            )

        def read_page(
            self,
            si: v.SysInfo,
            ce: int,
            blk: int,
            pg: int,
            pslc: bool = False,
        ) -> tuple[bytes, bytes]:
            reads.append(blk)
            fire("read")
            return cast(bytes, events.get("page", bytes(16384))), bytes(512)

    def sleep(seconds: float) -> None:
        nonlocal clock
        clock += seconds

    def run(fn: Callable[[], None], *steps: str | Exception, **kw: object) -> list[str]:
        """Call fn with a fresh script and return the IDENTIFY replies and commands in order."""
        script[:] = steps
        for used in (seen, reads, events, l2p_normal._STOP):
            used.clear()
        events.update(kw)
        fn()
        return seen

    def fails(
        kind: type[BaseException],
        fn: Callable[[], None],
        *steps: str | Exception,
        **kw: object,
    ) -> list[str]:
        try:
            run(fn, *steps, **kw)
        except kind as e:
            events["raised"] = e
            return seen
        raise AssertionError(f"{kind.__name__} not raised")

    def dump() -> None:
        l2p_normal.from_burner([(0, 1), (0, 2)], None)

    l2p_normal.log.disabled = True
    with (
        mock.patch.object(v, "Drive", FakeDrive),
        mock.patch.object(time, "monotonic", lambda: clock),
        mock.patch.object(time, "sleep", sleep),
        mock.patch.dict(os.environ, S11_MODELS=brand),
    ):
        assert run(l2p_normal.to_rom, rom) == [rom]
        assert run(l2p_normal.to_rom, burner, rom) == [burner] + back[1:] + [rom]
        assert run(l2p_normal.to_rom, brand, rom) == back + [rom]
        assert run(l2p_normal.to_rom, brand, brand, rom) == back * 2 + [rom]
        assert run(l2p_normal.to_rom, brand, rom, JUMP=v.VucError("x")) == back + [rom]  # the JUMP ran and reported an error
        # a silent drive gets no second JUMP
        assert run(
            l2p_normal.to_rom,
            brand,
            gone,
            OSError("x"),
            v.VucError("x"),
            v.sgio.SgioError("x"),
            rom,
        ) == back + [rom]
        # the wait counts from the end of the last send
        assert run(l2p_normal.to_rom, brand, brand, brand, *[gone] * 8, rom)[-4:] == back + [rom]
        assert run(l2p_normal.to_rom, brand, rom, jump_s=l2p_normal.ROM_WAIT_S) == back + [rom]
        assert run(
            l2p_normal.to_rom,
            brand,
            rom,
            jump_s=l2p_normal.ROM_WAIT_S,
            JUMP=v.sgio.SgioError("x"),
        ) == back + [rom]
        assert fails(v.VucError, l2p_normal.to_rom, brand).count("JUMP") == l2p_normal.ROM_JUMPS
        assert fails(v.VucError, l2p_normal.to_rom, gone) == []

        assert run(dump, *start) == full and len(reads) == 2 * 2 * len(l2p_normal.PAGES)
        # failed unlock or sysinfo: no read, return to ROM, exit with the cause
        for name in ("unlock", "sysinfo"):
            for bad in (v.VucError("no reply"), v.sgio.SgioError("no reply")):
                assert fails(SystemExit, dump, *start, **{name: bad}) == full and not reads
                assert "no reply" in str(events["raised"]) and "back in ROM" in str(events["raised"])
        # an unconfirmed return to ROM raises its own error
        assert (
            fails(v.VucError, dump, burner, brand, unlock=v.sgio.SgioError("x")).count("JUMP")
            == 1 + l2p_normal.ROM_JUMPS
        )
        for bad in (config.ConfigError("x"), FileNotFoundError("x"), v.SafetyViolation("x")):
            assert fails(type(bad), dump, *start, unlock=bad) == full and not reads
        # a hang or a reply without registers ends the read and returns to ROM
        for hang in (v.sgio.SgioError("x"), v.VucNoRegisters("x")):
            assert fails(type(hang), dump, *start, read=hang) == full and reads == [1]
        assert fails(v.VucError, dump, burner, brand).count("JUMP") == 1 + l2p_normal.ROM_JUMPS

        # real signals: the read stops between blocks and the return to ROM completes
        assert fails(SystemExit, dump, *start, read=signal.SIGTERM) == full and set(reads) == {1}
        assert fails(SystemExit, dump, *start, read=signal.SIGHUP) == full and set(reads) == {1}
        assert fails(SystemExit, dump, *start, JUMP=signal.SIGTERM) == full and not reads

        # both paths store pages unchanged, and a second run stops before its first command
        page = bytes(range(256)) * 64
        for steps, sent in (((burner, *start), [burner] + full), ((brand,), [brand, brand])):
            with (
                tempfile.TemporaryDirectory() as tmp,
                mock.patch("builtins.print") as shown,
                mock.patch.dict(os.environ, S11_OUTPUT=tmp, S11_FTL_BLOCKS=""),
            ):
                with open(os.path.join(tmp, "ftl-blocks.json"), "w") as f:
                    json.dump({"0:1": "e8ffff1f"}, f)
                dumped = os.path.join(tmp, "l2p-dump")
                # a run storing nothing leaves nothing to block the next run
                for nothing in ({"unlock": v.VucError("x")}, {}, {"read": v.VucError("x")}, {"ce_count": 0}):
                    assert (
                        fails(SystemExit, l2p_normal.main, *steps, **nothing) == sent
                        and not shown.called
                    )
                limit = resource.getrlimit(resource.RLIMIT_FSIZE)
                resource.setrlimit(resource.RLIMIT_FSIZE, (16000, limit[1]))
                try:
                    assert (
                        fails(OSError, l2p_normal.main, *steps, page=page) == sent
                        and not shown.called
                    )
                finally:
                    resource.setrlimit(resource.RLIMIT_FSIZE, limit)
                os.remove(os.path.join(dumped, f"ce0-b1-p{l2p_normal.PAGES[0]}-pslc.bin"))
                os.umask(0o002)  # permissive umask and directories left open by an earlier run
                os.chmod(tmp, 0o775)
                os.chmod(dumped, 0o775)
                assert run(l2p_normal.main, *steps, page=page) == sent
                shown.assert_called_once_with(dumped)
                assert (
                    sorted(os.listdir(dumped))
                    == sorted(f"ce0-b1-p{pg}-pslc.bin" for pg in l2p_normal.PAGES)
                )
                assert all(os.stat(path).st_mode & 0o777 == 0o700 for path in (tmp, dumped))
                assert all(
                    os.stat(page_file.path).st_mode & 0o777 == 0o600
                    for page_file in os.scandir(dumped)
                )
                assert open(os.path.join(dumped, "ce0-b1-p0-pslc.bin"), "rb").read() == page
                assert fails(SystemExit, l2p_normal.main, steps[0], page=page) == []

        # an empty map stops the run before the drive is opened
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, S11_OUTPUT=tmp, S11_FTL_BLOCKS=""),
        ):
            with open(os.path.join(tmp, "ftl-blocks.json"), "w") as f:
                json.dump({}, f)
            assert fails(SystemExit, l2p_normal.main, burner, rom) == [] and script == [burner, rom]
            assert "empty" in str(events["raised"])

        # a spacing variant keeps its mode, other variants and unlisted models get nothing after IDENTIFY
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.dict(os.environ, S11_OUTPUT=tmp, S11_FTL_BLOCKS=""),
        ):
            with open(os.path.join(tmp, "ftl-blocks.json"), "w") as f:
                json.dump({"0:1": "e8ffff1f"}, f)
            assert (
                fails(SystemExit, l2p_normal.main, "SATABURN  SB", *start)
                == ["SATABURN  SB"] + full
            )
            for model in ("SATAFIRM   S11", "SATAFIRM  S11", "SATAFIRM   S11 X", "PS3111 X", "SATAFIRM", "Other Brand"):
                assert fails(SystemExit, l2p_normal.main, model) == [model]

        # no usable normal-mode model in S11_MODELS: nothing is sent
        # mode prefixes, variants and abbreviations don't count: target() would refuse the real model
        unusable_models = [
            "",
            "SATAFIRM  S11,PS3111",
            "SATAFIRM",
            "SATAFIRM   S11 extra",
            brand[:15],
            f"SATAFIRM,{brand[:7]}",
        ]
        for models in unusable_models:
            os.environ["S11_MODELS"] = models
            assert fails(SystemExit, dump, burner) == []
        for models in (brand, brand[:16], f"SATAFIRM,AnyBrand,{brand[:16]}"):
            os.environ["S11_MODELS"] = models
            assert run(dump, *start) == full
    print("selftest OK")


if __name__ == "__main__":
    selftest()

#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
import runpy
import struct
import sys
import tempfile
from collections.abc import Callable
from typing import NoReturn, cast
from unittest import mock

sys.dont_write_bytecode = True
SK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, SK + "/common")
sys.path.insert(0, SK + "/rig")
sys.path.insert(0, SK + "/raw-scan")
import config  # noqa: E402
import ftl_checkpoint_diag as M  # noqa: E402
import sram_cache  # noqa: E402
import rig_corsair as R  # noqa: E402
import s11fw  # noqa: E402
import s11vuc as v  # noqa: E402


def selftest() -> None:
    ks = bytes(i % 251 + 1 for i in range(16384))  # nonzero, like the real stream
    s11fw.xor0561_stream = lambda: ks
    # drive-reported ATA error (status 0x50, error 0x01) in fixed-format sense
    unc = v.sgio.Result(2, bytes.fromhex("f00003015000010a00010000130000000000"), bytes(512), 0, 8)

    class FakeDrive:
        errors: list[Exception] = []  # raised one per read of block 2

        journal: list[str] = []  # log lines and drive/rig commands, in order

        def __init__(
            self,
            bad: tuple[int, ...] = (),
            raw: bytes = bytes(16384),
            error: Exception | None = None,
            meta: bytes = bytes(512),
            content: dict[int, bytes] = {},
            reply: v.sgio.Result = unc,
        ) -> None:
            self.bad = bad
            self.raw = raw
            self.error = error
            self.meta = meta
            self.content = content
            self.reply = reply

        def identify(self) -> bytes:
            self.journal.append("IDENTIFY")
            return bytes(512)

        def sysinfo(self) -> v.SysInfo:
            return cast(v.SysInfo, dict(vuc_mode=3, pages_per_block=16))

        def close(self) -> None:
            pass

        def read_page(
            self,
            si: v.SysInfo,
            ce: int,
            blk: int,
            pg: int,
            pslc: bool = False,
        ) -> tuple[bytes, bytes]:
            if blk == 2 and self.errors:
                raise self.errors.pop(0)
            if pg in self.bad:
                if self.error:
                    raise self.error
                v.reply_registers("READ_FLASH", self.reply)
            return (
                self.content.get(pg, self.raw) if pslc else self.raw,
                bytes(512) if pslc else self.meta,
            )

    class FakeRig:
        boots = 0

        def cycle(self, off_ms: int = 1500) -> str:
            FakeRig.boots += 1
            FakeDrive.journal.extend(("CYCLE", "IDENTIFY"))  # RigC.cycle() ends with the IDENTIFY of mode_now()
            return "satafirm"

    def run(*args: object, kind: str = M.COPY_HDR, **kw: object) -> M.BlockState:
        return M.read_block(
            FakeDrive(*args, **kw),
            cast(v.SysInfo, {"pages_per_block": 16}),
            0,
            0,
            kind,
        )

    def scan(
        tmp: str,
        *errors: Exception,
        seed: M.DiagState | None = None,
        **options: object,
    ) -> tuple[BaseException | None, int, M.DiagState]:
        """Run main() on blocks 1-3 from the seed state. Return the ending exception, the extra cold boots and the state."""
        FakeDrive.errors = list(errors)
        FakeDrive.journal = []
        FakeRig.boots = 0
        path = os.path.join(tmp, "ftl-ckpt-diag.json")
        if os.path.exists(path):
            os.remove(path)
        if seed:
            with open(path, "w") as f:
                json.dump(seed, f)
        ended = None
        try:
            M.main(**options)  # plain main() with no options keeps the defaults under test
        except (Exception, SystemExit) as e:
            ended = e
        return ended, FakeRig.boots - 1, json.load(open(path))

    assert run()["verdict"] == "erased" and run()["seq"] == 0
    r = run((4,))
    assert (
        r["verdict"] == M.READ_ERR
        and r["cls"][4] == M.READ_ERR
        and r["cls"][8] == "erased"
        and "seq" in r
    )
    r = run((0,))
    assert (
        r["verdict"] == M.READ_ERR
        and r["cls"][0] == M.READ_ERR
        and "seq" not in r
        and "hdr" not in r
    )
    assert run((4,), raw=b"\x78" * 16384)["verdict"] == "0x78"
    # a reply without registers (libata EH after a hang)
    hung = v.sgio.Result(2, bytes.fromhex("70000b000000000a00000000000000000000"), bytes(512), 0, 8)
    for pg in (0, 4):
        try:
            run((pg,), reply=hung)
        except v.VucNoRegisters:
            continue
        raise AssertionError("a reply without registers was stored as a read-error")
    for pg in range(16):
        r = run(content={pg: b"\x01" * 16384})
        assert r["verdict"] == "data" and r["cls"][pg] == "data" and len(r["cls"]) == 16
    # a 9283b669 block leaves only page 0 out of the verdict
    r = run(content={8: b"\x01" * 16384}, kind="9283b669")
    assert r["verdict"] == "data" and r["cls"][8] == "data" and len(r["cls"]) == 15
    r = run(content={0: b"\x01" * 16384}, kind="9283b669")
    assert r["verdict"] == "erased" and 0 not in r["cls"]
    # only the TLC read of page 0 fails here. pSLC page 0 is not read, so its read-error stays
    FakeDrive.errors = [v.VucError("x")]
    r = M.read_block(FakeDrive(), cast(v.SysInfo, {"pages_per_block": 16}), 0, 2, M.COPY_HDR)
    assert r["verdict"] == M.READ_ERR and r["cls"][0] == M.READ_ERR and "seq" not in r

    # the header comes from the TLC read. pSLC reads it as zeros
    tlc = bytes.fromhex(M.COPY_HDR) + b"\x01" + struct.pack("<H", 8000) + bytes(505)
    r = run(meta=tlc)
    assert r["seq"] == 8000 and r["hdr"].startswith(M.COPY_HDR)

    every_page: dict[int | str, str] = dict.fromkeys(map(str, range(16)), "erased")

    # only e8ffff1f blocks rank. Zero seq, a foreign header or no entry count as no seq
    def entry_of(seq: int, hdr: str = M.COPY_HDR) -> M.BlockState:
        return {"seq": seq, "hdr": hdr + "00", "verdict": "erased", "cls": every_page}

    kinds = {(0, 1): M.COPY_HDR, (0, 2): M.COPY_HDR, (0, 3): "9283b669"}
    constant = {"0:3": entry_of(39756, "9283b669")}
    assert M.rank_copies(
        {"0:1": entry_of(7), "0:2": entry_of(9), **constant},
        kinds,
    ) == ([(9, "0:2", "erased"), (7, "0:1", "erased")], 0)
    assert M.rank_copies(
        {"0:1": entry_of(0, "00000000"), "0:2": entry_of(0), **constant},
        kinds,
    ) == ([], 2)
    assert M.rank_copies(
        {"0:1": entry_of(7), "0:2": entry_of(0x7878, "78787878"), **constant},
        kinds,
    ) == ([(7, "0:1", "erased")], 1)
    assert M.rank_copies(
        {"0:1": entry_of(7), "0:2": {"verdict": "HANG", "err": "x"}, **constant},
        kinds,
    ) == ([(7, "0:1", "erased")], 1)
    assert M.rank_copies({"0:1": {"verdict": M.READ_ERR}, **constant}, kinds) == ([], 2)

    entry = 0x60000001
    M.VALS = {entry}

    def classify(page: bytes) -> tuple[str, int]:
        return sram_cache.classify(page, s11fw.xor0561, M.VALS)

    plain = struct.pack("<I", entry) * 50 + bytes(16184)
    assert classify(plain) == ("L2P-DATA", 50)
    assert classify(bytes(a ^ b for a, b in zip(plain, ks))) == ("L2P-DATA", 50)
    # read_block() passes its own decoder, so the scrambled page goes through it too
    assert run(raw=bytes(a ^ b for a, b in zip(plain, ks)))["best_hit"] == 50
    assert classify(struct.pack("<I", entry) * 49 + bytes(16188)) == ("data", 49)
    # the sentinel is a 64-byte 0x78 head, a shorter run is content
    assert classify(b"\x78" * 64 + b"\x01" * 16320) == ("0x78", 0)
    assert classify(b"\x78" * 63 + b"\x01" * 16321) == ("data", 0)

    for head in (b"\0", b"\xff"):
        assert classify(head * 16384) == ("erased", 0)
        assert classify(head * 64 + b"\x01" * 16320) == ("data", 0)
        r = run(raw=head * 64 + struct.pack("<I", entry) * 50 + bytes(16120))
        assert r["verdict"] == "L2P-DATA" and r["best_hit"] == 50 and r["cls"][4] == "L2P-DATA:50"

    with tempfile.TemporaryDirectory() as tmp:
        wide = os.path.join(tmp, "sram-wide.bin")
        with open(wide, "wb") as f:
            f.truncate(sram_cache.CACHE.stop * 4)
            f.seek(sram_cache.CACHE.start * 4)
            f.write(struct.pack("<3I", entry, 0x60000000 | 99, 0x60000000 | 100))
        with mock.patch.object(M, "PHYS_FRAMES", 100):
            assert M.cache_values(tmp) == {entry, 0x60000000 | 99}

        M.log.disabled = True
        with open(os.path.join(tmp, "ftl-blocks.json"), "w") as f:
            json.dump({"0:1": "e8ffff1f", "0:2": "e8ffff1f", "0:3": "e8ffff1f"}, f)
        stream, keys = os.path.join(tmp, "xor0561.bin"), os.path.join(tmp, "keys")
        with open(stream, "wb") as f:
            f.write(ks)
        os.mkdir(keys)
        for n, secret in ((1, b"\x5a" * 256), (3, b"\xa5" * 256)):
            with open(os.path.join(keys, f"vuc_key{n}.bin"), "wb") as f:
                f.write(secret)
        jpath = os.path.join(tmp, "vuc-commands.log")
        with (
            mock.patch.object(v, "Drive", FakeDrive),
            mock.patch.object(R, "RigC", FakeRig),
            mock.patch.object(
                R,
                "require_access",
                lambda: FakeDrive.journal.append("JOURNAL") or jpath,  # type: ignore[func-returns-value]
            ),
            mock.patch.dict(
                os.environ,
                S11_OUTPUT=tmp,
                S11_FTL_BLOCKS="",
                S11_XOR0561=stream,
                S11_VUC_KEYS=keys,
                S11_PORT=os.path.join(tmp, "sdz"),
            ),
            mock.patch("builtins.print") as shown,
        ):
            # inputs are logged and journaled by path and sha256, without content, before the first rig cycle
            with mock.patch.object(
                M.log,
                "info",
                lambda fmt, *a: FakeDrive.journal.append(fmt % a),
            ):
                scan(tmp)
            used = [f"{path} sha256={hashlib.sha256(open(path, 'rb').read()).hexdigest()}"
                    for path in (wide, os.path.join(tmp, "ftl-blocks.json"))]
            used += [f"{tmp}/ftl-blocks-unread.json absent", f"{stream} sha256={hashlib.sha256(ks).hexdigest()}"]
            key_fills = ((1, b"\x5a"), (3, b"\xa5"))
            used += [
                f"{keys}/vuc_key{n}.bin sha256={hashlib.sha256(secret * 256).hexdigest()}" for n, secret in key_fills
            ]
            assert M.inputs(tmp) == used, M.inputs(tmp)
            assert (
                FakeDrive.journal[:9]
                == [f"input {line}" for line in used] + ["JOURNAL", "CYCLE", "IDENTIFY"]
            ), FakeDrive.journal[:9]
            with open(jpath) as f:
                lines = f.read().splitlines()
            assert (
                len(lines) == 1
                and lines[0].endswith(f" {tmp}/sdz (ftl_checkpoint_diag) inputs: " + "; ".join(used))
            ), lines
            assert not any(
                ("5a" * 8) in line or ("a5" * 8) in line
                for line in FakeDrive.journal + lines
            )
            with mock.patch.dict(os.environ, S11_VUC_KEYS=tmp):
                assert M.inputs(tmp)[4:] == [f"{tmp}/vuc_key*.bin absent"]
            with mock.patch.dict(os.environ, S11_VUC_KEYS=""):
                assert M.inputs(tmp)[4:] == ["S11_VUC_KEYS absent"]
            def unread_line() -> object:
                return next(
                    c.args[-1]
                    for c in reversed(shown.call_args_list)
                    if "page 0 unread" in c.args[0]
                )

            def copy_line() -> str:
                return " ".join(
                    map(str, next(c.args for c in reversed(shown.call_args_list) if "current copy" in c.args[0])),
                )

            ended, _, _ = scan(
                tmp,
                seed=dict.fromkeys(("0:1", "0:2", "0:3"), entry_of(0, "00000000")),
            )
            assert ended is None and copy_line().endswith("without a seq: 3, blocks outside this read: unknown")
            unread_path = os.path.join(tmp, "ftl-blocks-unread.json")
            with open(unread_path, "w") as f:
                json.dump({}, f)
            # a block without a seq could hide a higher one: no current copy
            ended, _, _ = scan(
                tmp,
                seed={"0:1": entry_of(9), "0:2": entry_of(9), "0:3": entry_of(0)},
            )
            assert ended is None and copy_line().endswith("without a seq: 1, blocks outside this read: 0")
            ranked_seed = {"0:1": entry_of(9), "0:2": entry_of(9), "0:3": entry_of(7)}
            ended, _, _ = scan(tmp, seed=ranked_seed)
            assert ended is None and copy_line() == "current copy: seq 9 in 2 blocks: {'erased': 2}"
            # a block outside the map or a missing list could hide a higher seq
            with open(unread_path, "w") as f:
                json.dump({"0:4": "READ_FLASH: sense"}, f)
            ended, _, _ = scan(tmp, seed=ranked_seed)
            assert ended is None and copy_line().endswith("without a seq: 0, blocks outside this read: 1")
            os.remove(unread_path)
            ended, _, _ = scan(tmp, seed=ranked_seed)
            assert ended is None and copy_line().endswith("without a seq: 0, blocks outside this read: unknown")

            def readable_line(prefix: str) -> object:
                return next(
                    c.args[-1]
                    for c in reversed(shown.call_args_list)
                    if c.args[0].startswith(prefix)
                )

            kinds_path = os.path.join(tmp, "ftl-blocks.json")
            with open(kinds_path, "w") as f:
                json.dump({"0:1": "e8ffff1f", "0:2": "e8ffff1f", "0:3": "9283b669"}, f)
            scan(
                tmp,
                seed={
                    "0:1": entry_of(9),
                    "0:2": entry_of(9),
                    "0:3": {**entry_of(7, "9283b669"), "verdict": "data"},
                },
            )
            assert readable_line("all FTL-meta blocks") == 1 and readable_line(f"{M.COPY_HDR} blocks with readable") == 0
            assert sum(
                "blocks with readable content" in c.args[0]
                for c in shown.call_args_list[-11:]
            ) == 1
            # a 9283b669 entry with npages - 1 pages is finished. One fewer is partial
            complete: M.BlockState = {
                **entry_of(7, "9283b669"),
                "verdict": "data",
                "cls": {k: "data" for k in every_page if k != "0"},
            }
            copies = {"0:1": entry_of(9), "0:2": entry_of(9)}
            assert (
                len(complete["cls"]) == 15
                and scan(tmp, seed={**copies, "0:3": complete})[2]["0:3"] == complete
            )
            short: M.BlockState = {
                **complete,
                "cls": {k: "data" for k in every_page if k not in ("0", "15")},
            }
            assert len(scan(tmp, seed={**copies, "0:3": short})[2]["0:3"]["cls"]) == 15
            for no_copy in ({}, {"0:3": "9283b669"}):
                with open(kinds_path, "w") as f:
                    json.dump(no_copy, f)
                with mock.patch.object(R, "RigC", side_effect=AssertionError("rig reached")):
                    try:
                        M.main()
                    except SystemExit as e:
                        assert f"no {M.COPY_HDR} block" in cast(str, e.code)
                    else:
                        raise AssertionError("a map without copies was accepted")
            with open(kinds_path, "w") as f:
                json.dump({"0:1": "e8ffff1f", "0:2": "e8ffff1f", "0:3": "e8ffff1f"}, f)

            ended, boots, state = scan(tmp, v.VucError("x"))
            assert (
                ended is None
                and boots == 0
                and state["0:2"]["verdict"] == M.READ_ERR
                and "0:3" in state
            )
            assert unread_line() == "unknown"
            with open(unread_path, "w") as f:
                json.dump({"0:4": "READ_FLASH: sense"}, f)
            scan(tmp)
            assert unread_line() == 1
            # a damaged list stops the run before the first rig cycle
            open(unread_path, "w").close()
            ended, boots, _ = scan(tmp, seed={"0:1": {"verdict": "erased"}})
            assert isinstance(ended, ValueError) and boots == -1
            os.remove(unread_path)
            # a failed state fsync keeps the old state. The first fsync is the journal's
            with mock.patch.object(os, "fsync", side_effect=[None, OSError("x")]):
                ended, _, state = scan(tmp, seed={"0:1": {"verdict": "erased"}})
            assert isinstance(ended, OSError) and state == {"0:1": {"verdict": "erased"}}
            for failure in (v.sgio.SgioError("host_status=0x04"), v.VucNoRegisters("x")):
                ended, boots, state = scan(tmp, failure)
                assert ended is None and boots == 1 and state["0:2"]["verdict"] == "erased"
            for failure in (v.sgio.SgioError("host_status=0x04"), OSError("x"), v.VucNoRegisters("x")):
                ended, boots, state = scan(tmp, failure, failure)
                assert (
                    ended is None
                    and boots == 2
                    and state["0:2"]["verdict"] == "HANG"
                    and "0:3" in state
                )
            # a rerun reads a HANG block again and skips every other entry, read-error included
            seed: M.DiagState = {
                "0:1": {"verdict": "erased", "seq": 9, "cls": every_page},
                "0:2": {"verdict": "HANG", "err": "old"},
                "0:3": {"verdict": M.READ_ERR, "cls": {**every_page, "0": M.READ_ERR, "4": M.READ_ERR}},
            }
            ended, boots, state = scan(tmp, seed=seed)
            assert ended is None and boots == 0 and state["0:2"]["verdict"] == "erased"
            assert state["0:1"] == seed["0:1"] and state["0:3"] == seed["0:3"]
            assert readable_line("entries kept") == 2
            assert not any(
                "--skip-hang" in c.args[0] or "--ce" in c.args[0]
                for c in shown.call_args_list[-11:]
            )
            # the fault queued for block 2 would end the run on any read of it
            for hang in (seed["0:2"], cast(M.BlockState, {**seed["0:2"], "attempts": 1})):
                ended, boots, state = scan(
                    tmp,
                    AssertionError("x"),
                    seed={**seed, "0:2": hang},
                    skip_hang=True,
                )
                assert ended is None and boots == 0 and state == {**seed, "0:2": hang}
                assert readable_line("blocks erased") == 1 and readable_line("HANG blocks skipped") == ["0:2"]
                assert readable_line("entries kept") == 3
            for hang in (seed["0:2"], cast(M.BlockState, {**seed["0:2"], "attempts": 1})):
                ended, boots, state = scan(
                    tmp,
                    AssertionError("x"),
                    seed={"0:2": hang},
                    skip_hang=True,
                )
                assert (
                    ended is None
                    and boots == 0
                    and state["0:2"] == hang
                    and state["0:1"]["hdr"]
                    and state["0:3"]["hdr"]
                )
                assert readable_line("entries kept") == 1
            finished = dict.fromkeys(("0:1", "0:2", "0:3"), entry_of(7))
            ended, boots, state = scan(tmp, AssertionError("x"), seed=finished)
            assert (
                ended is None
                and boots == 0
                and state == finished
                and readable_line("entries kept") == 3
            )
            ended, boots, state = scan(tmp, AssertionError("x"), seed=finished, skip_hang=True)
            assert (
                ended is None
                and state == finished
                and readable_line("HANG blocks skipped") == []
            )
            # the state saved after HANG block 2:3 must keep the attempts of skipped HANG block 1:2
            with open(kinds_path, "w") as f:
                json.dump({"0:1": "e8ffff1f", "1:2": "e8ffff1f", "2:3": "e8ffff1f"}, f)
            other_ces: M.DiagState = {"0:1": entry_of(7), "1:2": {**seed["0:2"], "attempts": 1}}
            ended, boots, state = scan(
                tmp,
                AssertionError("x"),
                seed={**other_ces, "2:3": seed["0:2"]},
                ces={2},
            )
            assert (
                ended is None
                and boots == 0
                and state["2:3"]["hdr"]
                and {k: state[k] for k in other_ces} == other_ces
            )
            assert readable_line("CEs selected") == [2] and readable_line("blocks of the CEs outside") == 1
            assert copy_line().startswith("current copy: not established")
            # unselected blocks without an entry count as unread
            ended, boots, state = scan(
                tmp,
                AssertionError("x"),
                seed={"1:2": other_ces["1:2"]},
                ces={1, 2},
                skip_hang=True,
            )
            assert (
                ended is None
                and boots == 0
                and state["1:2"] == other_ces["1:2"]
                and "0:1" not in state
                and state["2:3"]["hdr"]
            )
            assert readable_line("CEs selected") == [1, 2] and readable_line("blocks of the CEs outside") == 1
            assert readable_line("HANG blocks skipped") == ["1:2"]
            ended, boots, state = scan(tmp, seed={"1:2": other_ces["1:2"]}, ces={0, 1, 2})
            assert (
                ended is None
                and state["1:2"]["verdict"] == "erased"
                and readable_line("blocks of the CEs outside") == 0
            )
            for wrong in ({3}, {1, 3}):
                with mock.patch.object(R, "RigC", side_effect=AssertionError("rig reached")):
                    ended, boots, state = scan(tmp, seed=other_ces, ces=wrong)
                assert (
                    isinstance(ended, SystemExit)
                    and "--ce [3]" in cast(str, ended.code)
                    and state == other_ces
                )
            with open(kinds_path, "w") as f:
                json.dump({"0:1": "e8ffff1f", "0:2": "e8ffff1f", "0:3": "e8ffff1f"}, f)
            assert (
                M.parse_args([]) == (False, None, set())
                and M.parse_args(["--skip-hang"]) == (True, None, set())
            )
            assert M.parse_args(["--ce", "2"]) == (False, {2}, set())
            assert M.parse_args(["--ce", "0,1", "--skip-hang", "--ce", "2"]) == (True, {0, 1, 2}, set())
            assert (
                M.parse_args(["--skip-page", "1534", "--ce", "1", "--skip-page", "3,4"])
                == (False, {1}, {3, 4, 1534})
            )
            wrong_args = [
                ["--skip-page"], ["--skip-page", ""], ["--skip-page", "x"],
                ["--bogus"],
                ["--ce"], ["--ce", ""], ["--ce", "1,,2"], ["--ce", "-1"], ["--ce", "x"], ["--ce=2"],
                ["2"],
                ["selftest", "extra"],
                ["--skip-hang", "selftest"],
            ]
            for wrong in wrong_args:
                try:
                    M.parse_args(wrong)
                except SystemExit as e:
                    assert e.code == M.USAGE
                else:
                    raise AssertionError(f"{wrong} was accepted")

            # __main__ must pass every flag to main(). A dropped --ce would become a full run
            def main_args(argv: list[str]) -> tuple[object, object, object]:
                seen: dict[str, object] = {}

                def stop() -> NoReturn:
                    seen.update(sys._getframe(1).f_locals)  # the frame of main() at its first line
                    raise SystemExit("main() reached")

                with (
                    mock.patch.object(sys, "argv", [M.__file__, *argv]),
                    mock.patch.object(config, "output_dir", stop),
                ):
                    try:
                        runpy.run_path(M.__file__, run_name="__main__")
                    except SystemExit as e:
                        assert e.code == "main() reached", e.code
                return seen["skip_hang"], seen["ces"], seen["skip"]
            assert main_args([]) == (False, None, set())
            assert main_args(["--ce", "2", "--skip-hang", "--skip-page", "7"]) == (True, {2}, {7})
            blk = M.read_block(
                FakeDrive(bad=(7,), error=v.sgio.SgioError("host_status=0x04")),
                cast(v.SysInfo, {"pages_per_block": 16}),
                0,
                0,
                M.COPY_HDR,
                frozenset({7}),
            )
            assert blk["cls"][7] == "skipped" and len(blk["cls"]) == 16 and blk["verdict"] == "erased", blk
            real_read = FakeDrive.read_page

            def hang_on_7(
                self: FakeDrive,
                si: v.SysInfo,
                ce: int,
                blk: int,
                pg: int,
                pslc: bool = False,
            ) -> tuple[bytes, bytes]:
                if pg == 7:
                    raise v.sgio.SgioError("host_status=0x04")
                return real_read(self, si, ce, blk, pg, pslc)

            with mock.patch.object(FakeDrive, "read_page", hang_on_7):
                ended, boots, state = scan(tmp, skip=frozenset({7}))
            block_keys = ("0:1", "0:2", "0:3")
            assert ended is None and boots == 0 and all(
                state[k]["cls"]["7"] == "skipped" and len(state[k]["cls"]) == 16 for k in block_keys
            )
            assert readable_line("pages marked skipped") == 3
            ended, boots, again = scan(tmp, seed=state)
            assert ended is None and again == state and readable_line("pages marked skipped") == 3
            for wrong in ({0}, {16}):
                ended, boots, again = scan(tmp, seed=state, skip=frozenset(wrong))
                assert (
                    isinstance(ended, SystemExit)
                    and "--skip-page" in cast(str, ended.code)
                    and again == state
                )
            # a partial entry is reread so its erased verdict cannot reach the gate
            sample = {"0:1": {"verdict": "erased", "seq": 9, "cls": {"1": "erased", "8": "erased"}}}
            ended, boots, state = scan(tmp, seed=sample)
            assert ended is None and len(state["0:1"]["cls"]) == 16 and state["0:1"]["hdr"]
            assert readable_line("entries kept") == 0
            failure = v.sgio.SgioError("host_status=0x04")
            ended, boots, state = scan(tmp, failure, failure, seed=seed)
            assert (
                ended is None
                and boots == 2
                and state["0:2"] == {"verdict": "HANG", "err": str(failure)}
            )
            failure = AssertionError("x")
            ended, boots, state = scan(tmp, failure, seed={"0:2": seed["0:2"]})
            assert (
                ended is failure
                and boots == 0
                and state["0:2"] == seed["0:2"]
                and "0:1" in state
            )
            # a reopen ending the run after the cold boot, as EACCES after re-enumeration does, leaves the attempt saved
            real_cycle, failure = FakeRig.cycle, v.sgio.SgioError("host_status=0x04")

            def exit_on(boot: int) -> Callable[[FakeRig, int], str]:
                def cycle(self: FakeRig, off_ms: int = 1500) -> str:
                    if FakeRig.boots + 1 == boot:
                        raise SystemExit("mode read: [Errno 13] Permission denied")
                    return real_cycle(self, off_ms)
                return cycle

            with (
                mock.patch.object(FakeRig, "cycle", exit_on(2)),
                mock.patch.object(M.log, "info", lambda fmt, *a: FakeDrive.journal.append(fmt % a)),
            ):
                ended, boots, cut = scan(tmp, failure)
            assert isinstance(ended, SystemExit) and boots == 0 and list(cut) == ["0:1", "0:2"]
            assert f"  hang ce0 b2 ({failure}) -> cold boot" in FakeDrive.journal, FakeDrive.journal[-3:]
            assert cut["0:2"] == {"verdict": "HANG", "err": str(failure), "attempts": 1}
            # the resume reads the other blocks before that one
            failure2 = AssertionError("x")
            ended, boots, state = scan(tmp, failure2, seed=cut)
            assert (
                ended is failure2
                and boots == 0
                and state["0:2"] == cut["0:2"]
                and "0:3" in state
            )
            # and gives it one more attempt. Two in total end in a HANG entry
            ended, boots, state = scan(tmp, failure, seed=cut)
            assert (
                ended is None
                and boots == 1
                and state["0:2"] == {"verdict": "HANG", "err": str(failure)}
                and "0:3" in state
            )
            # a reopen failing after the second cold boot keeps that HANG entry
            with mock.patch.object(FakeRig, "cycle", exit_on(3)):
                ended, boots, state = scan(tmp, failure, failure)
            assert (
                isinstance(ended, SystemExit)
                and boots == 1
                and state["0:2"] == {"verdict": "HANG", "err": str(failure)}
            )
            ended, boots, state = scan(tmp, failure, failure2)
            assert ended is failure2 and boots == 1 and state["0:2"] == cut["0:2"]
            for failure in (v.SafetyViolation("x"), AssertionError("x"), IndexError("x"), struct.error("x")):
                ended, boots, state = scan(tmp, failure, failure)
                assert ended is failure and boots == 0 and list(state) == ["0:1"]

    try:
        run((8,), error=v.sgio.SgioError("host_status=0x04"))
    except v.sgio.SgioError:
        print("selftest OK")
        return
    raise AssertionError("a hang was swallowed")


if __name__ == "__main__":
    selftest()

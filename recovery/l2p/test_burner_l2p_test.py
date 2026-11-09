#!/usr/bin/env python3
from __future__ import annotations

import errno
import json
import os
import resource
import struct
import sys
import tempfile
from typing import Self, cast
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE + "/../common")
sys.path.insert(0, HERE + "/../raw-scan")
sys.path.insert(0, HERE)
import burner_l2p_test  # noqa: E402
import s11vuc as v  # noqa: E402


def selftest() -> None:
    class FakeDrive:
        failures: dict[tuple[int, int, int, bool], Exception]
        failures = {}  # (ce, blk, pg, pslc) of each failing read, with its exception
        pages: dict[tuple[int, int, int, bool], tuple[bytes, bytes]]
        pages = {}  # (ce, blk, pg, pslc) of each read with its own page and metadata, the rest read as zeros
        on_disk: object = None  # the result file at the last failure

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *a: object) -> None:
            pass

        def identify(self) -> bytes:
            return bytes(46) + b"MB" + bytes(464)  # firmware BM, in ATA byte order

        def sysinfo(self) -> v.SysInfo:
            return cast(v.SysInfo, dict(vuc_mode=3, ce_count=2))

        def read_page(
            self,
            si: v.SysInfo,
            ce: int,
            blk: int,
            pg: int,
            pslc: bool = False,
        ) -> tuple[bytes, bytes]:
            failure = self.failures.get((ce, blk, pg, pslc))
            if failure:
                FakeDrive.on_disk = json.load(open(result)) if os.path.exists(result) else None
                raise failure
            return self.pages.get((ce, blk, pg, pslc), (bytes(16384), bytes(512)))

    burner_l2p_test.log.disabled = True
    # an L2P entry holds a physical index, a record a logical key, so each has its own limit
    with mock.patch.multiple(burner_l2p_test, PHYS_FRAMES=100, FRAMES=50):
        assert burner_l2p_test.l2p_like(
            struct.pack("<2I", 0x60000000 | 99, 0x60000000 | 100) + bytes(16376),
        ) == 1
        assert burner_l2p_test.rec_like(
            struct.pack("<6I", 49, 1, 49, 50, 1, 50) + bytes(16360),
        ) == 1
    with (
        tempfile.TemporaryDirectory() as tmp,
        mock.patch.object(v, "Drive", FakeDrive),
        mock.patch.dict(
            os.environ,
            S11_OUTPUT=tmp,
            S11_REFERENCE=os.path.join(tmp, "image"),
            S11_FTL_BLOCKS="",
        ),
        mock.patch("builtins.print"),
    ):
        open(os.environ["S11_REFERENCE"], "wb").close()
        with open(os.path.join(tmp, "ftl-blocks.json"), "w") as f:
            json.dump({"0:5": "e8ffff1f", "0:300": "e8ffff1f"}, f)
        result = os.path.join(tmp, "burner-l2p-test.json")

        def run(
            failures: dict[tuple[int, int, int, bool], Exception],
        ) -> burner_l2p_test.BurnerResult:
            """Run main() without the result of the previous run and return the saved result."""
            FakeDrive.failures = failures
            if os.path.exists(result):
                os.remove(result)
            burner_l2p_test.main()
            return cast(burner_l2p_test.BurnerResult, json.load(open(result)))

        erased = {
            f"ce0-b{blk}-p{pg}-pslc{s}": "erased"
            for blk in (5, 300)
            for pg in (0, 8, 64, 500)
            for s in (0, 1)
        }
        whole = {"complete": True, "ftl_meta": erased, "sanity": [], "records": {}, "read_errors": []}
        assert run({}) == whole
        # a blank head with content after it counts as content. Only a fully blank page is erased
        meta = struct.pack("<IxH", 8, 1) + bytes(505)
        for head in (b"\0", b"\xff"):
            content, blank = (head * 64 + struct.pack("<I", 5) * 4080, meta), (head * 16384, meta)
            FakeDrive.pages = {
                (0, 100, 10, False): content,
                (0, 101, 10, False): blank,
                (0, 5, 0, False): content,
                (0, 5, 8, False): blank,
                (0, 301, 200, False): content,
            }
            res = run({})
            assert res["sanity"] == [[100, 8, 0]] and res["records"] == {"ce0-b301-p200": 1354}
            assert res["ftl_meta"]["ce0-b5-p0-pslc0"].startswith("L2P-like=0 rec=1354 ")
            assert res["ftl_meta"]["ce0-b5-p8-pslc0"] == "erased"
            for name in ("burnerftl-ce0-b5-p0-pslc0.bin", "burnerrec-ce0-b301-p200.bin"):
                os.remove(os.path.join(tmp, name))
        FakeDrive.pages = {}
        # an ATA error skips its page in every stage and is recorded once
        each_stage = (
            (0, 100, 10, False),
            (0, 5, 0, True),
            (0, 300, 500, False),
            (1, 300, 500, False),
        )
        res = run(dict.fromkeys(each_stage, v.VucError("x")))
        assert res["read_errors"] == ["ce0-b100-p10-pslc0", "ce0-b5-p0-pslc1", "ce0-b300-p500-pslc0", "ce1-b300-p500-pslc0"]
        assert res["ftl_meta"].keys() == erased.keys() - set(res["read_errors"])
        with mock.patch.object(v, "Drive", side_effect=AssertionError("drive opened")):
            for left in ("burnerftl-ce0-b5-p0-pslc0.bin", "burnerrec-ce0-b300-p200.bin", "burner-l2p-test.json"):
                open(os.path.join(tmp, left), "a").close()
                try:
                    burner_l2p_test.main()
                except SystemExit as e:
                    assert left in str(e), e
                os.remove(os.path.join(tmp, left))

        def cut(
            read: tuple[int, int, int, bool],
            *errors: tuple[int, int, int, bool],
        ) -> tuple[object, object]:
            """Hang at one read after ATA errors at the others. Return the result file as the hang found it and as main() left it."""
            try:
                run(dict.fromkeys(errors, v.VucError("x")) | {read: hang})
            except type(hang):
                return FakeDrive.on_disk, json.load(open(result))
            raise AssertionError("a hang was swallowed")

        finished = dict(whole, complete=False)
        # a reply without registers stops the run like a hang, with no read_errors entry
        for hang in (v.sgio.SgioError("host_status=0x04"), v.VucNoRegisters("x")):
            assert cut((0, 100, 10, False)) == (None, dict(finished, ftl_meta={}))
            # the sanity stage is on disk before the first FTL-meta block
            sane = dict(finished, ftl_meta={}, read_errors=["ce0-b100-p10-pslc0"])
            assert cut((0, 5, 0, False), (0, 100, 10, False)) == (sane, sane)
            # a hang inside a block: earlier blocks are on disk, main() adds the cut block's reads
            block5 = {k: x for k, x in erased.items() if "-b5-" in k}
            cut_block = {"ce0-b300-p0-pslc0": "erased", "ce0-b300-p0-pslc1": "erased"}
            assert cut((0, 300, 8, False)) == (
                dict(finished, ftl_meta=block5),
                dict(finished, ftl_meta=block5 | cut_block),
            )
            # a hang in the record scan: finished stages and scanned blocks are on disk before it
            scanned = dict(finished, read_errors=["ce0-b300-p200-pslc0"])
            assert cut((0, 301, 200, False), (0, 300, 200, False)) == (scanned, scanned)
        os.remove(result)
        with (
            mock.patch.object(v, "Drive", side_effect=AssertionError("drive opened")),
            mock.patch.dict(os.environ, S11_FTL_BLOCKS=os.path.join(tmp, "none")),
        ):
            try:
                burner_l2p_test.main()
            except SystemExit as e:
                assert "block map" in str(e), e
            else:
                raise AssertionError("ran without the block map")
        assert not os.path.exists(result)
        # a failed page write ends the run before the next stage
        limit = resource.getrlimit(resource.RLIMIT_FSIZE)
        page_files = [
            ((0, 5, 0, False), "burnerftl-ce0-b5-p0-pslc0.bin"),
            ((0, 301, 200, False), "burnerrec-ce0-b301-p200.bin"),
        ]
        for read, name in page_files:
            FakeDrive.pages = {read: content}
            resource.setrlimit(resource.RLIMIT_FSIZE, (16000, limit[1]))
            try:
                run({})
            except OSError as e:
                assert e.errno == errno.EFBIG, e
            else:
                raise AssertionError("a failed page write was swallowed")
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, limit)
            res = json.load(open(result))
            assert res["complete"] is False and res["records"] == {}
            os.remove(os.path.join(tmp, name))
        # permissive umask and an open directory still end with mode 700 and owner-only files
        FakeDrive.failures, FakeDrive.pages = (
            {},
            {(0, 5, 0, False): content, (0, 301, 200, False): content},
        )
        opened = os.path.join(tmp, "opened")
        os.mkdir(opened)
        os.umask(0o002)
        os.chmod(opened, 0o775)
        with mock.patch.dict(
            os.environ,
            S11_OUTPUT=opened,
            S11_FTL_BLOCKS=os.path.join(tmp, "ftl-blocks.json"),
        ):
            burner_l2p_test.main()
        assert os.stat(opened).st_mode & 0o777 == 0o700
        assert sorted(os.listdir(opened)) == ["burner-l2p-test.json", "burnerftl-ce0-b5-p0-pslc0.bin", "burnerrec-ce0-b301-p200.bin"]
        assert all(entry.stat().st_mode & 0o777 == 0o600 for entry in os.scandir(opened))
    print("selftest OK")


if __name__ == "__main__":
    selftest()

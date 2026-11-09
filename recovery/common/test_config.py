#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402


def selftest() -> None:
    previous = os.umask(0o002)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            top = os.path.join(tmp, "out")
            with mock.patch.dict(os.environ, {"S11_OUTPUT": top, "S11_REFERENCE": "", "S11_FTL_BLOCKS": "", "S11_SUPERBLOCK": ""}):
                assert config.output_path() == top and not os.path.exists(top)
                with mock.patch.dict(os.environ, S11_OUTPUT=""):
                    assert config.output_path() == os.path.join(os.getcwd(), "ps3111-output")
                # an existing directory left open and a permissive umask still give owner-only directories and files
                os.makedirs(top, mode=0o775)
                os.chmod(top, 0o775)
                sub = config.private_dir("l2p-dump")
                assert sub == os.path.join(top, "l2p-dump") and os.umask(0o077) == 0o077
                assert {oct(os.stat(d).st_mode & 0o777) for d in (top, sub)} == {"0o700"}
                assert config.private_dir() == top
                # a shared directory or a mount point, also behind a link, stops the run with its mode unchanged
                link = os.path.join(tmp, "link")
                os.symlink(top, link)
                unsafe_dirs = [
                    (0o1700, False, top),
                    (0o702, False, top),
                    (0o700, True, top),
                    (0o700, True, link),
                ]
                for mode, mount, where in unsafe_dirs:
                    os.chmod(top, mode)
                    with (
                        mock.patch.object(
                            os.path,
                            "ismount",
                            lambda p: mount and p == os.path.realpath(top),
                        ),
                        mock.patch.dict(os.environ, S11_OUTPUT=where),
                    ):
                        try:
                            config.private_dir("x")
                        except SystemExit as e:
                            assert "shared directory or a mount point" in str(e), e
                        else:
                            raise AssertionError(f"private_dir() took mode {oct(mode)}, mount {mount}, {where}")
                    assert (
                        os.stat(top).st_mode & 0o7777 == mode
                        and not os.path.exists(os.path.join(top, "x"))
                    )
                os.chmod(top, 0o700)
                assert config.command_journal() == os.path.join(top, f"vuc-commands-{time.strftime('%Y%m%d')}.log")
                assert os.path.basename(config.command_journal("rom")).startswith("rom-commands-")
                assert config.ftl_blocks_path() == os.path.join(top, "ftl-blocks.json")
                with mock.patch.dict(os.environ, S11_FTL_BLOCKS="/x/map.json"):
                    assert config.ftl_blocks_path() == "/x/map.json"
                # a missing block map stops the run, a present one keeps its file order
                try:
                    config.ftl_blocks()
                except SystemExit as e:
                    assert f"FTL-meta block map not found: {config.ftl_blocks_path()}" in str(e), e
                else:
                    raise AssertionError("ran without the block map")
                with open(config.ftl_blocks_path(), "w") as f:
                    json.dump({"2:1254": "e8ffff1f", "0:96": "9283b669"}, f)
                assert (
                    list(config.ftl_blocks().items())
                    == [((2, 1254), "e8ffff1f"), ((0, 96), "9283b669")]
                )
                try:
                    config.reference_path()
                except SystemExit as e:
                    assert "S11_REFERENCE is not set" in str(e), e
                else:
                    raise AssertionError("no reference passed")
                with mock.patch.dict(os.environ, S11_REFERENCE="/env.img"):
                    assert (
                        config.reference_path() == "/env.img"
                        and config.reference_path("/arg.img") == "/arg.img"
                    )
                assert config.superblock() == config.SB_EXAMPLE
                sb = os.path.join(tmp, "sb.json")
                with open(sb, "w") as f:
                    json.dump([[2, 488], ["1", "7"]], f)
                with mock.patch.dict(os.environ, S11_SUPERBLOCK=sb):
                    assert config.superblock() == [(2, 488), (1, 7)]
    finally:
        os.umask(previous)
    print("selftest OK")


if __name__ == "__main__":
    selftest()

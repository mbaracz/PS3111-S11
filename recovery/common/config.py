#!/usr/bin/env python3
"""Runtime configuration and logging for the PS3111-S11 recovery tools.

Environment variables:
    S11_PORT            device node or /dev/disk/by-path link of the target drive (required for I/O)
    S11_OUTPUT          directory for dumps, logs and the command journal (default: ./ps3111-output)
    S11_FIRMWARE        path to the firmware .BIN image (required by load-burner and reflash)
    S11_VUC_KEYS        directory holding the VUC unlock keys vuc_key<N>.bin (required by unlock)
    S11_XOR0561         path to the 16 KiB XOR-0561 scrambler stream (required by FTL-meta tools and reflash)
    S11_RIG_PORT        serial port of the power-cycle rig (default: /dev/ttyACM0)
    S11_MODELS          extra accepted drive models, comma separated (added to the controller defaults)
    S11_TOTAL_SECTORS   user LBA count of the target drive (default: 234441648, the 120 GB LE200)
    S11_PHYS_FRAMES     limit of the physical frame index in an L2P entry (default: 50331648, the 120 GB LE200)
    S11_REFERENCE       reference image of the secured data, for the tools comparing against it
    S11_FTL_BLOCKS      FTL-meta block map (default: ftl-blocks.json in S11_OUTPUT)
    S11_SUPERBLOCK      path to the sample superblock, a JSON [[ce,blk], ...] list (default: SB_EXAMPLE, this LE200)
    S11_FTL_TEST        path to the FTL-meta blocks for ftl_access.py, a JSON [[ce,blk], ...] list (default: this LE200)
    S11_LOG_LEVEL       logging level: DEBUG, INFO (default), WARNING, ERROR
"""

from __future__ import annotations

import json
import logging
import os
import stat
import time
from collections.abc import Iterable

# Models the controller reports in ROM, burner and SATAFIRM mode. Brand models come from S11_MODELS.
CONTROLLER_MODELS = ("PS3111", "SATABURN SB", "SATABURN   SB", "SATAFIRM S11", "SATAFIRM   S11")


class ConfigError(Exception):
    """A required configuration value is missing or invalid."""


def _require(name: str, hint: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ConfigError(f"{name} is not set ({hint})")
    return value


def device_port() -> str:
    return _require("S11_PORT", "device node or /dev/disk/by-path link of the target drive")


def rig_port() -> str:
    return os.environ.get("S11_RIG_PORT", "/dev/ttyACM0")


def output_path() -> str:
    """S11_OUTPUT, or ./ps3111-output when it is unset or empty. Does not create it."""
    return os.environ.get("S11_OUTPUT") or os.path.join(os.getcwd(), "ps3111-output")


def output_dir() -> str:
    """Directory for dumps, logs and the command journal, created on first use."""
    path = output_path()
    os.makedirs(path, exist_ok=True)
    return path


def private_dir(*parts: str) -> str:
    """Owner-only output_dir(), or the subdirectory parts below it, for outputs with personal data.

    Sets an owner-only umask. Exits before any mode change when S11_OUTPUT is shared: sticky, writable by others or a mount point.
    """
    os.umask(0o077)
    top = output_dir()
    if (
        os.stat(top).st_mode & (stat.S_ISVTX | stat.S_IWOTH)
        or os.path.ismount(os.path.realpath(top))
    ):  # a link to a mount root too
        raise SystemExit(f"S11_OUTPUT={top} is a shared directory or a mount point: point it at a directory of your own")
    path = os.path.join(top, *parts)
    os.makedirs(path, exist_ok=True)
    for d in dict.fromkeys((top, path)):
        os.chmod(d, 0o700)  # makedirs leaves the mode of an existing directory alone
    return path


def command_journal(prefix: str = "vuc") -> str:
    """Today's command journal <prefix>-commands-YYYYMMDD.log in output_dir()."""
    return os.path.join(output_dir(), f"{prefix}-commands-{time.strftime('%Y%m%d')}.log")


def journal_append(path: str, dev: str, who: str, text: str) -> None:
    """Append one line in the s11vuc.Drive journal format and fsync it, so it survives a host hang."""
    with open(path, "a") as j:
        j.write(f"{time.strftime('%FT%T')} {dev} ({who}) {text}\n")
        j.flush()
        os.fsync(j.fileno())


def reference_path(path: str | None = None) -> str:
    """Reference image of the secured data: the command line path when given, else S11_REFERENCE. Exits without either."""
    path = path or os.environ.get("S11_REFERENCE")
    if not path:
        raise SystemExit("S11_REFERENCE is not set (path to the reference image of the secured data, or an argument where the tool takes one)")
    return path


def ftl_blocks_path() -> str:
    """FTL-meta block map: S11_FTL_BLOCKS, else ftl-blocks.json in output_dir()."""
    return os.environ.get("S11_FTL_BLOCKS") or os.path.join(output_dir(), "ftl-blocks.json")


def ftl_blocks() -> dict[tuple[int, int], str]:
    """FTL-meta block map as {(ce, blk): page 0 header}, in file order. Exits when the map is missing."""
    path = ftl_blocks_path()
    if not os.path.exists(path):
        raise SystemExit(f"FTL-meta block map not found: {path} (run capture_re.py first or set S11_FTL_BLOCKS)")
    return {
        (int(k.split(":")[0]), int(k.split(":")[1])): hdr
        for k, hdr in json.load(open(path)).items()
    }


def save_output(tag: str, data: bytes) -> str:
    """Write data to a new <tag>-<time>.bin in output_dir() and return its path.

    Never overwrites: a name taken within the same second gets -1, -2, ...
    """
    stem = os.path.join(output_dir(), f"{tag}-{time.strftime('%Y%m%dT%H%M%S')}")
    n = 0
    while True:
        path = f"{stem}-{n}.bin" if n else f"{stem}.bin"
        try:
            with open(path, "xb") as f:
                f.write(data)
            return path
        except FileExistsError:
            n += 1


def firmware_path() -> str:
    return _require("S11_FIRMWARE", "path to the firmware .BIN image")


def vuc_key_path(index: int) -> str:
    directory = _require("S11_VUC_KEYS", "directory with vuc_key<N>.bin unlock keys")
    return os.path.join(directory, f"vuc_key{index}.bin")


def xor0561_path() -> str:
    """16 KiB XOR-0561 scrambler stream."""
    return _require("S11_XOR0561", "path to the 16 KiB XOR-0561 stream")


def accepted_models() -> tuple[str, ...]:
    """Drive models target() accepts, as a tuple of whole models."""
    extra = os.environ.get("S11_MODELS", "")
    return CONTROLLER_MODELS + tuple(m.strip() for m in extra.split(",") if m.strip())


def _model_key(model: str) -> str:
    """Model as compared: the 16 characters sysfs keeps, with runs of spaces collapsed."""
    return " ".join(model[:16].split())


def model_matches(model: str, entries: Iterable[str]) -> bool:
    """True if a sysfs or IDENTIFY model equals one of the entries, compared by _model_key()."""
    return _model_key(model) in {_model_key(m) for m in entries}


def model_accepted(model: str) -> bool:
    """True if a model equals one of the accepted models."""
    return model_matches(model, accepted_models())


def total_sectors() -> int:
    """User LBA count of the target drive (default: 234441648, the 120 GB LE200)."""
    value = os.environ.get("S11_TOTAL_SECTORS") or "234441648"
    if not value.isdecimal() or int(value) == 0:
        raise ConfigError(f"S11_TOTAL_SECTORS={value}: expected a positive sector count")
    return int(value)


def phys_frames() -> int:
    """Exclusive limit of the physical frame index in an L2P entry (default: 50331648, the 120 GB LE200).

    Separate from total_sectors(): physical indexes run past the user frame count.
    """
    value = os.environ.get("S11_PHYS_FRAMES") or "50331648"
    if not value.isdecimal() or int(value) == 0:
        raise ConfigError(f"S11_PHYS_FRAMES={value}: expected a positive frame count")
    return int(value)


SB_EXAMPLE = [
    (0, 490), (0, 491), (0, 492), (0, 493),
    (1, 480), (1, 481), (1, 482), (1, 483),
    (2, 488), (2, 489), (2, 490), (2, 491)
]


def pairs_from_env(name: str, default: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """(ce, blk) pairs from the JSON [[ce,blk], ...] file named by the variable name, else default."""
    path = os.environ.get(name)
    if not path:
        return default
    with open(path) as f:
        return [(int(a), int(b)) for a, b in json.load(f)]


def superblock() -> list[tuple[int, int]]:
    """Sample superblock as (ce, blk) pairs: the JSON [[ce,blk], ...] file in S11_SUPERBLOCK, else SB_EXAMPLE."""
    return pairs_from_env("S11_SUPERBLOCK", SB_EXAMPLE)


_configured = False


def setup_logging() -> None:
    """Configure the root logger once, from S11_LOG_LEVEL (default INFO)."""
    global _configured
    if _configured:
        return
    level = os.environ.get("S11_LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    _configured = True


def get_logger(name: str) -> logging.Logger:
    setup_logging()
    return logging.getLogger(name)

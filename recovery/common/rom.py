#!/usr/bin/env python3
"""Read-only ATA commands to a PS3111 drive in ROM mode (SBRM02.0), with a whitelist and an append-only journal.

Any command off the read whitelist raises SafetyViolation.
Each command is journaled and fsync-ed before sending.
It holds the SgDevice lock, the same lock s11vuc.Drive takes.

    python3-rawio -I rom.py identify          # IDENTIFY DEVICE -> output dir
    python3-rawio -I rom.py readbuf           # READ BUFFER (512 B) -> output dir
    python3-rawio -I rom.py read <lba>        # READ SECTORS, one sector -> output dir
"""

from __future__ import annotations

import os
import sys
from typing import cast

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402
import sgio  # noqa: E402

if not __debug__:
    sys.exit("rom.py: the safety checks are asserts and -O removes them, run without -O")

log = config.get_logger("rom")

ROM_SECTORS = 40961  # LBA range the ROM IDENTIFY reports

# Read-only ATA commands.
ALLOW = {
    0xEC: "IDENTIFY DEVICE",
    0xE4: "READ BUFFER",
    0x20: "READ SECTORS",
}
# Declared by the ROM IDENTIFY. They write to the controller or NAND.
DENY = {0x92: "DOWNLOAD MICROCODE", 0xE8: "WRITE BUFFER"}


class SafetyViolation(Exception):
    pass


def check(cmd: int) -> None:
    if cmd in DENY:
        raise SafetyViolation(f"0x{cmd:02X} {DENY[cmd]}: writes, off the whitelist")
    if cmd not in ALLOW:
        raise SafetyViolation(f"0x{cmd:02X}: off the whitelist")


def target() -> tuple[str, str]:
    """Resolve the target drive in ROM mode only: sysfs model PS3111."""
    port = config.device_port()
    dev = os.path.realpath(port)
    name = os.path.basename(dev)
    if not os.path.exists(port) or not name.startswith("sd"):
        raise SafetyViolation(f"no block device at {port}")
    sysdev = f"/sys/block/{name}/device"
    model = open(f"{sysdev}/model").read().strip()
    rev = open(f"{sysdev}/rev").read().strip()
    if model != "PS3111":
        raise SafetyViolation(f"{dev}: model {model!r}, expected PS3111 (ROM mode)")
    return dev, f"{model} rev={rev}"


def send_pio_in(cmd: int, nbytes: int = 512, lba: int = 0) -> bytes:
    check(cmd)
    dev, who = target()
    cdb = sgio.build_ata_pt12(cmd, count=nbytes // 512, lba=lba, device=0x40 if cmd == 0x20 else 0,
                              protocol=sgio.PROT_PIO_IN, tdir_from_dev=True, t_length=2)
    journal = config.command_journal("rom")
    with sgio.SgDevice(dev) as d:  # lock first: a refused command leaves no journal entry
        config.journal_append(journal, dev, who, f"{ALLOW[cmd]} lba={lba} CDB={cdb.hex()}")  # before sending
        try:
            r = d.execute(cdb, sgio.SG_DXFER_FROM_DEV, in_len=nbytes)
        except (sgio.SgioError, OSError) as e:
            config.journal_append(journal, dev, who, f"ERROR {ALLOW[cmd]} lba={lba} {type(e).__name__}: {e}")
            raise
    if r.check_condition:
        raise sgio.SgioError(f"CHECK CONDITION, sense={r.sense.hex()}")
    return r.data


save = config.save_output


def parse_args(argv: list[str]) -> tuple[str, int | None]:
    """Command and LBA (None without one) of argv. Exits with the usage text on a negative LBA or anything no usage line allows."""
    if argv in (["identify"], ["readbuf"]):
        return argv[0], None
    if len(argv) == 2 and argv[0] == "read":
        try:
            lba = int(argv[1], 0)
        except ValueError:
            sys.exit(__doc__)
        if lba >= 0:
            return "read", lba
    sys.exit(__doc__)


if __name__ == "__main__":
    op, lba = parse_args(sys.argv[1:])
    if op == "read":
        assert 0 <= cast(int, lba) < ROM_SECTORS, f"LBA outside the {ROM_SECTORS} sectors of the ROM IDENTIFY"
        data = send_pio_in(0x20, lba=cast(int, lba))
        print(save(f"rom-lba{lba}", data), len(data), "B")
    elif op in ("identify", "readbuf"):
        cmd = 0xEC if op == "identify" else 0xE4
        data = send_pio_in(cmd)
        print(save(f"rom-{op}", data), len(data), "B")

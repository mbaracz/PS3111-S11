#!/usr/bin/env python3
"""Phison PS3111 vendor-unique commands (VUC) over ATA PASS-THROUGH(16), with a whitelist and an append-only journal.

Each VUC is an APKey, then 0x21 to read or 0x31 to write or send no data.
The APKey is STANDBY IMMEDIATE 0xE0 with count 0x6F and LBA 0xFAEFFE.
Feature = VUC code, LBA = parameters.
Drive.vuc() admits only reads and writes to controller RAM or state.
NAND write or erase, flashing and on-NAND configuration are denied.
Drive._ata() is unchecked. The l2p and reflash tools use it for DOWNLOAD MICROCODE 0x92 and WRITE_REGISTER 0x60.
l2p_normal also sends JUMP 0x0F through it, after its APKEY.
Env: S11_PORT, S11_OUTPUT, S11_MODELS (extra accepted models), S11_VUC_KEYS (unlock), S11_FIRMWARE (load-burner).

    python3-rawio -I s11vuc.py identify
    python3-rawio -I s11vuc.py sysinfo                    # SYSTEM_INFO 0x13
    python3-rawio -I s11vuc.py unlock                     # challenge-response, key from S11_VUC_KEYS
    python3-rawio -I s11vuc.py peek <address> [size]      # READ_REGISTER 0x61
    python3-rawio -I s11vuc.py sram <address> <size>      # SRAM region to a file
    python3-rawio -I s11vuc.py crc <address> <size>       # CHECK_CRC 0x30
    python3-rawio -I s11vuc.py flashid                    # flash ID of every CE
    python3-rawio -I s11vuc.py blockmap <channel>         # BLOCK_MAP 0xFB
    python3-rawio -I s11vuc.py page <ce> <block> <page> [pslc] [noecc]
    python3-rawio -I s11vuc.py scan-meta [page] [pslc]    # metadata of one page in every block
    python3-rawio -I s11vuc.py load-burner [file.BIN]     # ROM mode -> burner in RAM (file or S11_FIRMWARE)
"""

from __future__ import annotations

import glob
import hashlib
import os
import struct
import sys
import time
from collections import Counter
from typing import TYPE_CHECKING, Self, TextIO, TypedDict, cast, overload

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402
import s11fw  # noqa: E402
import sgio  # noqa: E402

if not __debug__:
    sys.exit("s11vuc.py: the safety checks are asserts and -O removes them, run without -O")

log = config.get_logger("s11vuc")

SECTOR = 512

CMD_READ = 0x21
CMD_WRITE = 0x31
CMD_STANDBY = 0xE0
CMD_IDENTIFY = 0xEC
CMD_DLMC = 0x92

# Read-only VUCs (drive to host).
READ_OK = {
    0x10: "READ_FLASH",
    0x12: "READ_SRAM",
    0x13: "SYSTEM_INFO",
    0x14: "FLASH_ID",
    0x15: "FLASH_ID_ALL",
    0x28: "READ_INFO_BLOCK",
    0x30: "CHECK_CRC",
    0x31: "VERIFY_FLASH",
    0x61: "READ_REGISTER",
    0xA7: "ONFI_PARAMETER_PAGE",
    0xA8: "MAX_BAD_PER_PLANE",
    0xBE: "VERIFY_PRAM_ICODE",
    0xC5: "VUC_UNLOCK_READ",
    0xDA: "READ_PRODUCT_HISTORY",
    0xFB: "BLOCK_MAP",
}
# These VUCs write only controller RAM or state. A power cycle reverts them.
WRITE_RAM_OK = {
    0x0F: "JUMP",
    0x24: "SET_PARAMETER",
    0x40: "PROGRAM_PRAM",
    0xBD: "PROGRAM_PRAM_ICODE",
    0xC4: "VUC_UNLOCK_START",
    0xC6: "VUC_UNLOCK_WRITE",
    0xC7: "VUC_LOCK",
}
# Explicitly denied: NAND write or erase, flashing, configuration changes.
DENY = {
    0x01: "RESTART",
    0x02: "RESET_SMART",
    0x08: "PREFORMAT",
    0x20: "WRITE_FLASH",
    0x22: "ERASE_FLASH",
    0x25: "WRITE_INFO_BLOCK",
    0x26: "ERASE_ALL_BLOCK",
    0x41: "PROGRAM_FLASH_HEADER",
    0x60: "WRITE_REGISTER",
    0x80: "SEND_SEED",
    0x82: "PROGRAM_FLASH_CODE",
    0xDB: "WRITE_PRODUCT_HISTORY",
}


class ApKey(TypedDict):
    count: int
    lba: int


APKEY: ApKey = dict(count=0x6F, lba=0xFAEFFE)


def pt16(
    command: int,
    features: int = 0,
    count: int = 0,
    lba: int = 0,
    device: int = 0,
    protocol: int = sgio.PROT_NON_DATA,
    tdir_from_dev: bool = False,
    t_length: int = 0,
    ck_cond: bool = True,
) -> bytes:
    """ATA PASS-THROUGH(16) per SAT: bytes 7..12 = LBA[31:24],[7:0],[39:32],[15:8],[47:40],[23:16].

    Built by hand. A builder with LBA[23:16] in byte 10 corrupts the APKey LBA.
    """
    b = lba.to_bytes(6, "little")
    byte2 = (int(ck_cond) << 5) | (int(tdir_from_dev) << 3) | (1 << 2) | (t_length & 3)
    return bytes([0x85, (protocol & 0xF) << 1, byte2, features >> 8, features & 0xFF,
                  count >> 8, count & 0xFF, b[3], b[0], b[4], b[1], b[5], b[2],
                  device & 0xFF, command & 0xFF, 0])


class SafetyViolation(Exception):
    model: str
    pass


class VucError(Exception):
    pass


class VucNoRegisters(VucError):
    """A failed reply without ATA registers. The drive reported nothing, as when libata EH ends a hang."""


def check(direction: str, feature: int) -> None:
    if feature in DENY:
        raise SafetyViolation(f"VUC 0x{feature:02X} {DENY[feature]}: denied")
    table = READ_OK if direction == "r" else WRITE_RAM_OK
    if feature not in table:
        raise SafetyViolation(f"VUC 0x{feature:02X} ({direction}): off the whitelist")


def target() -> tuple[str, str]:
    """Resolve the target drive and refuse any model outside config.accepted_models().

    The model gate keeps commands off an unrelated disk when S11_PORT is wrong. The model refusal carries the model in .model.
    """
    port = config.device_port()
    dev = os.path.realpath(port)
    name = os.path.basename(dev)
    if not os.path.exists(port) or not name.startswith("sd"):
        raise SafetyViolation(f"no block device at {port}")
    model = open(f"/sys/block/{name}/device/model").read().strip()
    if not config.model_accepted(model):
        refusal = SafetyViolation(
            f"{port} -> {dev} reports model {model!r}, which is not an accepted PS3111 model (check S11_PORT or S11_MODELS)"
        )
        refusal.model = model
        raise refusal
    return dev, model


def reply_registers(what: str, r: sgio.Result) -> sgio.AtaRegisters | None:
    """ATA registers of a reply. Raises VucError on a failure, VucNoRegisters when the failed reply has none."""
    regs = r.ata_registers()
    if r.failed():
        ata = f"status=0x{regs['status']:02x} error=0x{regs['error']:02x} " if regs else ""
        raise (VucError if regs else VucNoRegisters)(f"{what}: {ata}sense={r.sense.hex()}")
    return regs


class Drive:
    """A target PS3111 drive, with an append-only command journal.

    The SgDevice lock keeps a second process from interleaving APKeys. Interleaved APKeys hang the burner.
    """

    _page = ""  # address of the NAND page being read, for its REPLY lines

    def __init__(self, timeout_ms: int = 15000) -> None:
        self._journal: TextIO | None = None
        self._journal_path = config.command_journal()
        self.dev, self.model = target()
        self.d = sgio.SgDevice(self.dev, timeout_ms)
        log.info("opened %s (%s)", self.dev, self.model)

    def _log(self, what: str, cdb: bytes, data: bytes | None = None) -> None:
        # Written before sending, so a hang leaves a trace.
        extra = f" data_len={len(data)} data_head={data[:16].hex()}" if data else ""
        self._journal_line(f"{what} CDB={cdb.hex()}{extra}")

    def _log_reply(self, what: str, r: sgio.Result) -> None:
        # Scanners drop the buffer of a failed read, so this line is its only record.
        # Count and hash only: the data can be user data.
        digest = hashlib.blake2b(r.data, digest_size=16).hexdigest()
        self._journal_line(f"REPLY {what} sense={r.sense.hex()} regs={r.ata_registers()} "
                           f"data_len={len(r.data)} nonzero={len(r.data) - r.data.count(0)} blake2b={digest}")

    def _journal_line(self, text: str) -> None:
        # Flush only, since an fsync per command is too slow. journal_sync() does it at checkpoints.
        if self._journal is None:
            self._journal = open(self._journal_path, "a")
        self._journal.write(f"{time.strftime('%FT%T')} {self.dev} ({self.model}) {text}\n")
        self._journal.flush()

    def journal_sync(self) -> None:
        """fsync the command journal. Call at checkpoints and before exit."""
        if self._journal is not None:
            os.fsync(self._journal.fileno())

    def close(self) -> None:
        self.d.close()
        self.journal_sync()
        if self._journal is not None:
            self._journal.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *a: object) -> None:
        self.close()

    def _ata(
        self,
        what: str,
        command: int,
        feature: int = 0,
        count: int = 0,
        lba: int = 0,
        device: int = 0,
        data_in: int = 0,
        data_out: bytes | None = None,
    ) -> tuple[bytes | None, sgio.AtaRegisters | None]:
        if data_out is not None:
            prot, direction = sgio.PROT_PIO_OUT, sgio.SG_DXFER_TO_DEV
            count = -(-len(data_out) // SECTOR)
            data_out = data_out + b"\0" * (-len(data_out) % SECTOR)
        elif data_in:
            prot, direction = sgio.PROT_PIO_IN, sgio.SG_DXFER_FROM_DEV
            count = -(-data_in // SECTOR)
        else:
            prot, direction = sgio.PROT_NON_DATA, sgio.SG_DXFER_NONE
        # More than 128 sectors (64 KiB) per transfer hangs the burner.
        assert 0 < count <= 128 or prot == sgio.PROT_NON_DATA, f"transfer {count} sectors > 128"
        cdb = pt16(command, features=feature, count=count, lba=lba, device=device, protocol=prot,
                   tdir_from_dev=bool(data_in), t_length=2 if prot != sgio.PROT_NON_DATA else 0)
        self._log(what, cdb, data_out)
        try:
            r = self.d.execute(cdb, direction, data=data_out or b"", in_len=count * SECTOR if data_in else 0)
        except (sgio.SgioError, OSError) as e:
            # otherwise a timeout or transport error leaves only the CDB in the journal
            self._journal_line(f"ERROR {what}{self._page} {type(e).__name__}: {e}")
            raise
        # Always log a DLMC reply: only its registers tell an accepted segment from an ignored one.
        if data_in or command == CMD_DLMC or r.failed():
            self._log_reply(what + self._page, r)
        regs = reply_registers(what, r)
        return r.data[:data_in] if data_in else None, regs

    def identify(self) -> bytes:
        data, _ = self._ata("IDENTIFY", CMD_IDENTIFY, data_in=SECTOR)
        return cast(bytes, data)

    if TYPE_CHECKING:
        @overload
        def vuc(self, feature: int, data: int, lba: int = 0) -> bytes: ...
        @overload
        def vuc(self, feature: int, data: bytes | None = None, lba: int = 0) -> None: ...

    def vuc(self, feature: int, data: int | bytes | None = None, lba: int = 0) -> bytes | None:
        """data: int = read that many bytes, bytes = write, None = no data (writes one sector of zeros)."""
        reading = isinstance(data, int)
        check("r" if reading else "w", feature)
        name = (READ_OK if reading else WRITE_RAM_OK)[feature]
        self._ata("APKEY", CMD_STANDBY, **APKEY)
        if reading:
            out, _ = self._ata(
                f"VUC {name} lba=0x{lba:x}",
                CMD_READ,
                feature=feature,
                lba=lba,
                data_in=cast(int, data),
            )
            return out
        self._ata(f"VUC {name} lba=0x{lba:x}", CMD_WRITE, feature=feature, lba=lba,
                  data_out=cast(bytes, data) if data else b"\0")
        return None

    def set_parameter(self, data: bytes) -> None:
        self.vuc(0x24, data)

    def peek(self, address: int, size: int = 4) -> bytes:
        """READ_REGISTER: any address in the controller space, in 4/2/1 B chunks."""
        out = bytearray()
        while len(out) < size:
            rem = size - len(out)
            n = 4 if rem >= 4 else 2 if rem >= 2 else 1
            self.set_parameter((address + len(out)).to_bytes(4, "little"))
            r = self.vuc(0x61, 4 + n, lba=n << 8)
            out += r[4:4 + n]
        return bytes(out)

    def check_crc(self, address: int, size: int) -> int:
        """CHECK_CRC 0x30: controller CRC-32 of a RAM region. 0x55AA55AA means the section checksum matches."""
        self.set_parameter(struct.pack("<LL", address, size))
        r = self.vuc(0x30, 12)
        return cast(int, struct.unpack_from("<8xL", r)[0])

    def program_pram(self, address: int, data: bytes) -> None:
        """PROGRAM_PRAM 0x40: write plaintext code to IRAM in 64 KiB chunks, then run CHECK_CRC."""
        step = 128 * SECTOR
        for o in range(0, len(data), step):
            chunk = data[o:o + step]
            self.set_parameter(struct.pack("<LL", address + o, len(chunk)))
            self.vuc(0x40, chunk, lba=0)
        crc = self.check_crc(address, len(data))
        if crc != 0x55AA55AA:
            raise VucError(f"CHECK_CRC 0x{address:08x}+0x{len(data):x} = 0x{crc:08x}")

    def program_icode(self, data: bytes) -> None:
        """PROGRAM_PRAM_ICODE 0xBD + VERIFY 0xBE: SRAM section in its file form (XOR 0xFF)."""
        step = 128 * SECTOR
        for o in range(0, len(data), step):
            chunk = data[o:o + step]
            idx = o // step
            final = len(data) - o <= step
            self.vuc(0xBD, chunk, lba=(int(final) << 8) | (idx << 16))
            back = self.vuc(0xBE, len(chunk), lba=idx << 16)
            if back != chunk:
                raise VucError(f"VERIFY_PRAM_ICODE: block {idx} mismatch")

    def sysinfo(self) -> SysInfo:
        """Parsed SYSTEM_INFO. Raises VucError on zero geometry.

        An all-zero reply carries no ATA error and would end a scan at once with rc 0.
        """
        si = parse_sysinfo(self.vuc(0x13, SYSINFO.size))
        if si["ce_count"] * si["blocks_per_die"] == 0:
            raise VucError(f"SYSTEM_INFO: zero geometry (ce_count {si['ce_count']}, blocks_per_die {si['blocks_per_die']}), the firmware gave no usable reply")
        return si

    def unlock(self) -> int:
        """Challenge-response (C4/C5/C6) with the VUC key from S11_VUC_KEYS. Changes RAM state only.

        Needs engineering mode already active. The burner starts in that mode. Entering engineering mode takes DOWNLOAD MICROCODE. unlock() never sends it.
        """
        si = self.sysinfo()
        # mode 0: firmware without a lock mode. sysinfo() already refused an all-zero reply. psychite skips unlock there
        if si["vuc_mode"] in (0, 3, 4):
            return si["vuc_mode"]
        if si["vuc_mode"] != 2:
            raise VucError(f"VUC mode {si['vuc_mode']}: engineering mode needed, and entering it takes DLMC, which unlock() does not send")
        key = open(config.vuc_key_path(si["vuc_key"]), "rb").read()
        fold = bytearray(32)
        for i, x in enumerate(key):
            fold[i % 32] ^= x
        seed = int.from_bytes(fold[:4], "little")
        self.vuc(0xC4)
        chal = self.vuc(0xC5, SECTOR)
        resp = s11fw.crc16_cipher(chal, seed)
        fold = bytearray(32)
        for i, x in enumerate(resp):
            fold[i % 32] ^= x
        resp = s11fw.crc16_cipher(resp, seed ^ int.from_bytes(fold[:4], "little"))
        self.vuc(0xC6, resp)
        mode = self.sysinfo()["vuc_mode"]
        if mode != 3:
            raise VucError(f"unlock failed, mode {mode}")
        return mode

    def ce_addresses(self, si: SysInfo) -> list[int]:
        return [b for b in range(si["ce_bitmap"].bit_length()) if si["ce_bitmap"] >> b & 1]

    def flash_ids(self, si: SysInfo) -> dict[int, bytes]:
        ces = self.ce_addresses(si)
        raw = self.vuc(0x15, ces[-1] * 8 + 8)
        return {ce: raw[ce * 8:ce * 8 + 8] for ce in ces}

    def block_map(self, si: SysInfo, channel: int) -> tuple[int, ...]:
        """BLOCK_MAP 0xFB: one word per block of the channel's first CE. Byte 0 is the type, the rest the page count."""
        n = (si["dies_per_ce"] - 1) * si["die_stride"] + si["blocks_per_die"]
        size = -(-n * 4 // 4096) * 4096
        raw = self.vuc(0xFB, size, lba=channel << 8)
        return struct.unpack_from(f"<{n}L", raw)

    def read_page(
        self,
        si: SysInfo,
        ce_index: int,
        block: int,
        page: int,
        pslc: bool = False,
        no_ecc: bool = False,
    ) -> tuple[bytes, bytes]:
        """READ_FLASH 0x10: the page and its 512 B of metadata. Controller ECC applies unless no_ecc."""
        ce = self.ce_addresses(si)[ce_index]
        assert 0 <= block < si["blocks_per_die"] and 0 <= page < si["pages_per_block"]
        lba = (1 << 16) | (int(pslc) << 15) | (int(no_ecc) << 14) | 1
        n = si["sectors_per_page"] * SECTOR
        raw = self._read_flash(ce_index, ce, block, page, n + SECTOR, lba)
        return raw[:n], raw[n:]

    def read_meta(
        self,
        si: SysInfo,
        ce_index: int,
        block: int,
        page: int,
        pslc: bool = False,
    ) -> bytes:
        """READ_FLASH with bit 13 set: only the 512 B of metadata (OOB)."""
        ce = self.ce_addresses(si)[ce_index]
        lba = (1 << 16) | (int(pslc) << 15) | (1 << 13) | 1
        return self._read_flash(ce_index, ce, block, page, SECTOR, lba)

    def _read_flash(
        self,
        ce_index: int,
        ce: int,
        block: int,
        page: int,
        size: int,
        lba: int,
    ) -> bytes:
        # The page address is in neither the CDB nor data_head, so the REPLY line carries it.
        self._page = f" ce={ce_index} ce_addr={ce} block={block} page={page}"
        try:
            self.set_parameter(struct.pack("<20xBxHH", ce, block, page))
            return self.vuc(0x10, size, lba=lba)
        finally:
            self._page = ""

    def read_sram(self, address: int, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            n = min(size - len(out), 32 * SECTOR)
            self.set_parameter((address + len(out)).to_bytes(4, "little"))
            out += self.vuc(0x12, n)
        return bytes(out)


SYSINFO = struct.Struct("<BxBBHB3xBB4xL8xL8xL28xBBxB124xB3xH2x3L16x2LB2xB2H76xQ8x8s9s2xB54xH4x2sB35xL46x")
SYSINFO_FIELDS = ("ce_count channel_count sram_size_log2 pages_per_block dies_per_ce die_interleave "
                  "die_interleave_factor blocks_per_die blocks_per_ce sectors_per_page "
                  "channel_interleave_factor planes_per_die form_factor blocks_per_superblock die_stride "
                  "superblock_index_count sectors_per_superblock superblock_count ce_error_low "
                  "sectors_per_superblock_page flash_interface protected_mode fw_update_count "
                  "su_update_count ce_bitmap fw_version fw_date icode_programmed physical_page_size "
                  "vuc_key vuc_mode ce_error_high").split()


class SysInfo(TypedDict):
    ce_count: int
    channel_count: int
    sram_size_log2: int
    pages_per_block: int
    dies_per_ce: int
    die_interleave: int
    die_interleave_factor: int
    blocks_per_die: int
    blocks_per_ce: int
    sectors_per_page: int
    channel_interleave_factor: int
    planes_per_die: int
    form_factor: int
    blocks_per_superblock: int
    die_stride: int
    superblock_index_count: int
    sectors_per_superblock: int
    superblock_count: int
    ce_error_low: int
    sectors_per_superblock_page: int
    flash_interface: int
    protected_mode: int
    fw_update_count: int
    su_update_count: int
    ce_bitmap: int
    fw_version: str
    fw_date: str
    icode_programmed: int
    physical_page_size: int
    vuc_key: int
    vuc_mode: int
    ce_error_high: int


def parse_sysinfo(data: bytes) -> SysInfo:
    """Field layout per the psychite system_info structure.

    vuc_mode: 0 none reported, 1 locked, 2 eng, 3 unlocked, 4 no lock.
    """
    d = dict(zip(SYSINFO_FIELDS, SYSINFO.unpack_from(data)))
    d["fw_version"] = ata_string(d["fw_version"])
    d["fw_date"] = d["fw_date"].decode("ascii", "replace")
    d["vuc_key"] = int.from_bytes(d["vuc_key"], "big")
    return cast(SysInfo, d)


def ata_string(b: bytes) -> str:
    return (
        b"".join(b[i:i + 2][::-1] for i in range(0, len(b), 2))
        .decode("ascii", "replace")
        .strip()
    )


def identity(idf: bytes) -> tuple[str, str, str]:
    return ata_string(idf[54:94]), ata_string(idf[46:54]), ata_string(idf[20:40])


def refuse_existing(directory: str, *patterns: str) -> None:
    """Exit if a file matching one of the glob patterns exists in directory.

    Call before the first drive command so a refused run sends nothing.
    """
    found = [p for pat in patterns for p in glob.glob(os.path.join(glob.escape(directory), pat))]
    if found:
        sys.exit(f"{len(found)} existing output(s), first {found[0]}: move them away or set S11_OUTPUT to a new directory")


save = config.save_output

# Fewest and most arguments of each command, then the flags allowed after them.
COMMANDS: dict[str, tuple[int, int, *tuple[str, ...]]] = {
    "identify": (0, 0), "sysinfo": (0, 0), "unlock": (0, 0), "flashid": (0, 0),
    "peek": (1, 2), "sram": (2, 2), "crc": (2, 2), "blockmap": (1, 1),
    "page": (3, 3, "pslc", "noecc"), "scan-meta": (0, 1, "pslc"), "load-burner": (0, 1),
}


def parse_args(argv: list[str]) -> tuple[str, list[int] | list[str], set[str]]:
    """Command, arguments and flags of argv, with the numbers parsed. Exits with the usage text on a negative number or anything no usage line allows."""
    op, *args = argv or [""]
    if op not in COMMANDS:
        sys.exit(__doc__)
    fewest, most, *allowed = COMMANDS[op]
    flags: set[str] = set()
    while args and args[-1] in allowed and args[-1] not in flags:
        flags.add(args.pop())
    if not fewest <= len(args) <= most:
        sys.exit(__doc__)
    if op == "load-burner":  # its argument is a file path
        return op, args, flags
    try:
        numbers = [int(a) if op == "blockmap" else int(a, 0) for a in args]
    except ValueError:
        sys.exit(__doc__)
    if any(n < 0 for n in numbers):  # page -1 would read the last CE, blockmap -1 leave an APKey with no VUC
        sys.exit(__doc__)
    return op, numbers, flags


def _main() -> int:
    # before Drive(): the usage message needs no S11_PORT and must not take the device lock
    op, args, flags = parse_args(sys.argv[1:])
    config.private_dir()
    with Drive() as drv:
        if op == "identify":
            idf = drv.identify()
            print(identity(idf), save("vuc-identify", idf))
        elif op == "peek":
            addr = cast(int, args[0])
            size = cast(int, args[1]) if len(args) > 1 else 4
            data = drv.peek(addr, size)
            print(data.hex() if size <= 64 else save(f"peek-{addr:08x}", data))
        elif op == "sram":
            addr, size = cast(list[int], args)
            print(save(f"sram-{addr:08x}", drv.read_sram(addr, size)))
        elif op == "load-burner":
            model, fw, _ = identity(drv.identify())
            if model != "PS3111" or not fw.startswith("SBR"):
                raise SafetyViolation(f"not ROM mode: {model} {fw}")
            path = args[0] if args else config.firmware_path()
            h, burner, _ = s11fw.parse_firmware(open(path, "rb").read())
            secs, parts = s11fw.decrypt_burner(burner)
            assert all(s11fw.section_ok(p) for p in parts if p), "burner section CRC"
            for i, (sec, code) in enumerate(zip(secs, parts)):
                if sec and i != s11fw.SRAM_SECTION:
                    log.info("PROGRAM_PRAM [%d] 0x%08x 0x%x", i, sec["burner_addr"], len(cast(bytes, code)))
                    drv.program_pram(sec["burner_addr"], cast(bytes, code))
            log.info("JUMP")
            drv.vuc(0x0F)
            time.sleep(1)
            sram = parts[s11fw.SRAM_SECTION]
            if sram:
                log.info("PROGRAM_PRAM_ICODE 0x%x", len(sram))
                drv.program_icode(bytes(x ^ 0xFF for x in sram))
            idf = drv.identify()
            print("after JUMP:", identity(idf), save("vuc-identify-burner", idf))
        elif op == "unlock":
            print("vuc_mode", drv.unlock())
        elif op == "flashid":
            si = drv.sysinfo()
            for ce, fid in drv.flash_ids(si).items():
                print(f"CE{ce}: {fid.hex()}")
        elif op == "blockmap":
            si = drv.sysinfo()
            bm = drv.block_map(si, cast(int, args[0]))
            print(save(f"blockmap-ch{sys.argv[2]}", struct.pack(f"<{len(bm)}L", *bm)))
            print(Counter(x & 0xFF for x in bm))
        elif op == "page":
            si = drv.sysinfo()
            ce, blk, pg = cast(list[int], args)
            flags = [f for f in ("pslc", "noecc") if f in flags]  # type: ignore[assignment]
            data, meta = drv.read_page(si, ce, blk, pg, "pslc" in flags, "noecc" in flags)
            path = save("-".join([f"page-ce{ce}-b{blk}-p{pg}", *flags]), data + meta)
            print(path, "meta", meta[:16].hex(), "unique", len(set(data)))
        elif op == "scan-meta":
            si = drv.sysinfo()
            pg = cast(int, args[0]) if args else 0
            pslc = "pslc" in flags
            out = bytearray()
            t0 = time.time()
            for ce in range(si["ce_count"]):
                for blk in range(si["blocks_per_die"]):
                    try:
                        m = drv.read_meta(si, ce, blk, pg, pslc)
                    except VucError:
                        m = b"\xEE" * SECTOR  # read-error marker
                    out += m[:64]
                log.info("CE%d done %.0fs", ce, time.time() - t0)
            print(save(f"scanmeta-p{pg}{'-pslc' if pslc else ''}", bytes(out)))
        elif op == "crc":
            print(hex(drv.check_crc(*cast(list[int], args))))
        elif op == "sysinfo":
            data = drv.vuc(0x13, SYSINFO.size)
            print(save("vuc-sysinfo", data))
            print(parse_sysinfo(data))
    return 0


if __name__ == "__main__":
    sys.exit(_main())

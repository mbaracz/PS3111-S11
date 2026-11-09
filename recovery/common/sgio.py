#!/usr/bin/env python3
"""SG_IO transport for ATA PASS-THROUGH on Linux, without sg3-utils.

build_ata_pt12 builds 28-bit PASS-THROUGH(12) for ROM mode. s11vuc.pt16 builds PASS-THROUGH(16).
ATA output registers come back in the sense data on native SATA. Through a USB bridge they read as zero.
SgDevice holds an exclusive flock on the node while open. It excludes only tools taking the same lock.
"""

from __future__ import annotations

import array
import ctypes
import fcntl
import os
import time
from typing import Self, TypedDict, cast

SG_IO = 0x2285
SG_DXFER_NONE = -1
SG_DXFER_TO_DEV = -2
SG_DXFER_FROM_DEV = -3

# ATA protocol field in the CDB (bits 4:1).
PROT_NON_DATA = 3
PROT_PIO_IN = 4
PROT_PIO_OUT = 5
PROT_DMA = 6
PROT_UDMA_IN = 10
PROT_UDMA_OUT = 11

# udev holds LOCK_SH on a whole disk while it handles an event. Wait that long for it.
LOCK_WAIT_S = 5
LOCK_POLL_S = 0.1


class SgioError(Exception):
    pass


class _sg_io_hdr(ctypes.Structure):
    _fields_ = [
        ("interface_id", ctypes.c_int),
        ("dxfer_direction", ctypes.c_int),
        ("cmd_len", ctypes.c_ubyte),
        ("mx_sb_len", ctypes.c_ubyte),
        ("iovec_count", ctypes.c_ushort),
        ("dxfer_len", ctypes.c_uint),
        ("dxferp", ctypes.c_void_p),
        ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p),
        ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint),
        ("pack_id", ctypes.c_int),
        ("usr_ptr", ctypes.c_void_p),
        ("status", ctypes.c_ubyte),
        ("masked_status", ctypes.c_ubyte),
        ("msg_status", ctypes.c_ubyte),
        ("sb_len_wr", ctypes.c_ubyte),
        ("host_status", ctypes.c_ushort),
        ("driver_status", ctypes.c_ushort),
        ("resid", ctypes.c_int),
        ("duration", ctypes.c_uint),
        ("info", ctypes.c_uint),
    ]


class AtaRegisters(TypedDict):
    error: int
    status: int
    device: int
    count: int
    lba_low: int
    lba_mid: int
    lba_high: int


class Result:
    def __init__(
        self,
        scsi_status: int,
        sense: bytes,
        data: bytes,
        host_status: int,
        driver_status: int,
    ) -> None:
        self.scsi_status = scsi_status
        self.sense = sense
        self.data = data
        self.host_status = host_status
        self.driver_status = driver_status

    @property
    def check_condition(self) -> bool:
        return self.scsi_status == 0x02

    def sense_fields(self) -> tuple[int, int, int] | None:
        """Sense key, ASC and ASCQ as a tuple, or None if the sense is missing or has an unknown format."""
        sense = self.sense
        if len(sense) >= 4 and sense[0] & 0x7F in (0x72, 0x73):
            return sense[1] & 0x0F, sense[2], sense[3]
        if len(sense) >= 14 and sense[0] & 0x7F in (0x70, 0x71):
            return sense[2] & 0x0F, sense[12], sense[13]
        return None

    def failed(self) -> bool:
        """True on ERR or DF in the ATA status, or on a CHECK CONDITION other than the plain CK_COND reply.

        The plain CK_COND reply has sense key 0, or key 1 with 00/1D. Data of a failed command must not be used.
        """
        regs = self.ata_registers()
        if regs and regs["status"] & 0x21:
            return True
        if not self.check_condition:
            return False
        fields = self.sense_fields()
        return fields is None or not (fields[0] == 0 or fields == (1, 0x00, 0x1D))

    def ata_registers(self) -> AtaRegisters | None:
        """ATA registers from descriptor or fixed sense as a dict. None when the sense holds none, as through a bridge."""
        sense = self.sense
        if not sense:
            return None
        sense_format = sense[0] & 0x7F
        if sense_format in (0x72, 0x73):  # descriptor format
            index = 8
            while index + 2 <= len(sense):
                if sense[index] == 0x09 and sense[index + 1] >= 12 and index + 14 <= len(sense):
                    d = sense[index : index + 14]
                    return dict(error=d[3], status=d[13], device=d[12], count=d[5],
                                lba_low=d[7], lba_mid=d[9], lba_high=d[11])
                if index + 1 < len(sense):
                    index += sense[index + 1] + 2
                else:
                    index += len(sense)
        elif sense_format in (0x70, 0x71):  # fixed format: registers in bytes 3..6 and 9..11
            # without VALID or 00/1D the sense came from above libata and holds no registers
            if (
                len(sense) >= 14
                and (sense[0] & 0x80 or sense[12:14] == b"\x00\x1d")
            ):
                return dict(error=sense[3], status=sense[4], device=sense[5], count=sense[6],
                            lba_low=sense[9], lba_mid=sense[10], lba_high=sense[11])
        return None


class SgDevice:
    def __init__(self, path: str, timeout_ms: int = 5000) -> None:
        self.path = path
        self.timeout_ms = timeout_ms
        self.fd: int | None = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            self._lock()
        except BaseException:
            # a raw fd has no finalizer: a leaked one keeps the lock and a reopen sees the drive busy
            self.close()
            raise

    def _lock(self) -> None:
        """Take the exclusive lock, repeating for LOCK_WAIT_S to outlast a udev LOCK_SH."""
        deadline = time.monotonic() + LOCK_WAIT_S
        while True:
            try:
                fcntl.flock(cast(int, self.fd), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SgioError(f"drive busy: {self.path} is locked, commands must not interleave") from None
                time.sleep(LOCK_POLL_S)

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def execute(self, cdb: bytes, direction: int, data: bytes = b"", in_len: int = 0) -> Result:
        """Send a CDB with an SG_DXFER_* direction and return a Result.

        A short transfer raises SgioError. A failed CHECK CONDITION goes back to the caller even when short.
        """
        if direction == SG_DXFER_TO_DEV:
            data_buffer = array.array("B", data)
            data_len = len(data)
        elif direction == SG_DXFER_FROM_DEV:
            data_buffer = array.array("B", bytes(in_len))
            data_len = in_len
        else:
            data_buffer = array.array("B", [])
            data_len = 0
        cdb_buffer = array.array("B", cdb)
        sense_buffer = array.array("B", bytes(64))

        header = _sg_io_hdr()
        header.interface_id = ord("S")
        header.dxfer_direction = direction
        header.cmd_len = len(cdb)
        header.mx_sb_len = len(sense_buffer)
        header.dxfer_len = data_len
        header.dxferp = data_buffer.buffer_info()[0] if data_len else 0
        header.cmdp = cdb_buffer.buffer_info()[0]
        header.sbp = sense_buffer.buffer_info()[0]
        header.timeout = self.timeout_ms

        fcntl.ioctl(self.fd, SG_IO, header)  # type: ignore[arg-type]

        if header.host_status:
            raise SgioError(f"host_status=0x{header.host_status:02x} (transport failed, possibly in a USB bridge)")
        sense = bytes(sense_buffer[: header.sb_len_wr])
        if header.status not in (0, 0x02):
            raise SgioError(f"scsi_status=0x{header.status:02x}")
        # DRIVER_SENSE (8) comes with every CHECK CONDITION. Other driver errors must not pass as data.
        sense_only = header.driver_status == 8 and header.status == 0x02 and sense
        if header.driver_status and not sense_only:
            raise SgioError(f"driver_status=0x{header.driver_status:02x}")
        received = bytes(data_buffer[:data_len]) if direction == SG_DXFER_FROM_DEV else b""
        result = Result(header.status, sense, received, header.host_status, header.driver_status)
        # Under CK_COND (s11vuc) every reply is a CHECK CONDITION, so failed() decides.
        # GOOD status keeps the check: rom.py rejects only a CHECK CONDITION.
        if header.resid and not (result.check_condition and result.failed()):
            raise SgioError(
                f"incomplete transfer: resid={header.resid}, expected={data_len} B, "
                f"scsi_status=0x{header.status:02x}, sense={sense.hex()}"
            )
        return result


def build_ata_pt12(
    command: int,
    features: int = 0,
    count: int = 0,
    lba: int = 0,
    device: int = 0,
    protocol: int = PROT_NON_DATA,
    tdir_from_dev: bool = False,
    t_length: int = 0,
    byte_block: bool = True,
    ck_cond: bool = False,
) -> bytes:
    """ATA PASS-THROUGH(12) CDB, opcode 0xA1, for 28-bit commands."""
    byte1 = (protocol & 0xF) << 1
    byte2 = ((int(ck_cond) << 5) | (int(tdir_from_dev) << 3) | (int(byte_block) << 2) | (t_length & 3))
    return bytes([0xA1, byte1, byte2, features & 0xFF, count & 0xFF,
                  lba & 0xFF, (lba >> 8) & 0xFF, (lba >> 16) & 0xFF, device & 0xFF, command & 0xFF, 0, 0])

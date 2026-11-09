#!/usr/bin/env python3
"""
s11reflash.py: reload PS3111 firmware through DOWNLOAD MICROCODE (0x92) mode 3, writing the NAND FW area.

Sends the image in 512 B segments, like the vendor tool. Then sends IDENTIFY at each of POST_CHECK_S.
The drive stays powered.
In SATAFIRM mode only the NORMAL install type is allowed. After a hang, power cycle and run again from offset 0.

Destructive write. The drive serial and mode must match --expect-serial and --expect-mode.
The image must match --sha256 and pass validation. --confirm must be given.

    S11_PORT=... S11_FIRMWARE=... S11_XOR0561=... python3-rawio -I recovery/reflash/s11reflash.py \\
        --expect-serial <serial> --expect-mode satafirm --sha256 <sha256> --confirm
"""
from __future__ import annotations

import os, sys, time, hashlib, argparse, struct
from typing import cast
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "rig"))
import config
import rig_corsair as rig
import s11fw
import s11vuc as v

log = config.get_logger("s11reflash")

DLMC = v.CMD_DLMC
SEG_SECTORS = 1  # 512 B per segment, like the vendor tool
SECTOR = v.SECTOR
MODES = ("satafirm", "normal")  # the firmware of these modes may accept DLMC
# Only NORMAL (0x00) has been tried in SATAFIRM.
# FORCE (0xDD) skips the flash compatibility check and is never allowed.
INSTALL_OK = {"satafirm": (0x00,), "normal": (0x00, 0xDC)}
# IDENTIFY goes out at these seconds after the last segment
POST_CHECK_S = (2, 10, 30, 60)
FW_TYPE_NORMAL = 1


def validate_image(data: bytes, mode: str) -> s11fw.FirmwareHeader:
    """Exit unless the image is well formed and a plain firmware install allowed in this mode."""
    try:
        h, burner, normal = s11fw.parse_firmware(data)
        _, burner_parts = s11fw.decrypt_burner(burner)
        _, normal_parts, _ = s11fw.decrypt_normal(normal)
    except (AssertionError, struct.error) as e:
        raise SystemExit(f"error: not a valid firmware image ({e})")
    if h["install"] not in INSTALL_OK[mode]:
        allowed = ", ".join(f"0x{t:02X}" for t in INSTALL_OK[mode])
        raise SystemExit(f"error: install type 0x{h['install']:02X} is not allowed in {mode} mode (allowed: {allowed})")
    if h["fw_type"] != FW_TYPE_NORMAL or h["eng"]:
        raise SystemExit(f"error: not a normal firmware image (type {h['fw_type']}, engineering {h['eng']})")
    if not (any(burner_parts) and any(normal_parts)):  # the CRC check below passes a part without sections
        raise SystemExit("error: the burner or the normal part of the image has no section")
    if not all(s11fw.section_ok(p) for p in burner_parts + normal_parts if p):
        raise SystemExit("error: firmware section CRC mismatch")
    return h


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--firmware", default=None,
                help="firmware .BIN image to flash, default S11_FIRMWARE")
    p.add_argument("--expect-serial", default=os.environ.get("S11_EXPECT_SERIAL"),
                   help="serial of the only drive allowed to be reflashed, "
                        "required, or set S11_EXPECT_SERIAL")
    p.add_argument("--expect-mode", default=os.environ.get("S11_EXPECT_MODE"),
                   help="mode the drive must be in, one of: %s, "
                        "required, or set S11_EXPECT_MODE" % ", ".join(MODES))
    p.add_argument("--sha256", default=os.environ.get("S11_FIRMWARE_SHA256"),
                   help="expected image sha256, required, or set S11_FIRMWARE_SHA256")
    p.add_argument("--confirm", action="store_true",
                   help="required acknowledgement that this writes firmware to NAND (destructive)")
    return p.parse_args()


def reflash(args: argparse.Namespace) -> None:
    expect_serial = (args.expect_serial or "").strip()
    if not expect_serial:
        raise SystemExit("error: --expect-serial (or S11_EXPECT_SERIAL) is required so a foreign "
                         "drive cannot be reflashed by accident")
    if args.expect_mode not in MODES:
        raise SystemExit(f"error: --expect-mode (or S11_EXPECT_MODE) must be one of: {', '.join(MODES)}")
    if not args.sha256:
        raise SystemExit("error: --sha256 (or S11_FIRMWARE_SHA256) is required so the exact image is pinned")
    if not (args.confirm or os.environ.get("S11_CONFIRM") == "1"):
        raise SystemExit("error: --confirm (or S11_CONFIRM=1) is required. This writes firmware to "
                         "the drive NAND and is destructive")
    firmware = args.firmware or config.firmware_path()

    data = open(firmware, "rb").read()
    h = hashlib.sha256(data).hexdigest()
    if h != args.sha256.lower():
        raise SystemExit(f"error: image sha256 {h} != expected {args.sha256.lower()}")
    if len(data) % SECTOR:
        raise SystemExit(f"error: image not sector aligned: {len(data)} bytes")
    validate_image(data, args.expect_mode)
    step = SEG_SECTORS * SECTOR
    nseg = len(data) // step
    log.info("image %d bytes, %d segments x %d sectors", len(data), nseg, SEG_SECTORS)

    with v.Drive() as d:
        model, fw, serial = v.identity(d.identify())
        log.info("drive model=%r fw=%r serial=%r", model, fw, serial)
        if serial.strip() != expect_serial:
            raise SystemExit(f"stop: drive serial {serial.strip()!r} != expected {expect_serial!r}, "
                             "refusing to reflash a foreign drive")
        # target() checked the sysfs model, and sysfs can lag a mode change. The IDENTIFY model is current.
        mode = rig.mode_of(model)
        if mode != args.expect_mode:
            raise SystemExit(f"stop: drive mode {mode!r} (model {model!r}) != expected {args.expect_mode!r}")

        log.warning("writing firmware to NAND on serial %s. This overwrites the FW area and cannot "
                    "be undone", expect_serial)
        log.info("reflash start %s", time.strftime("%T"))
        t0 = time.monotonic()
        counts = []  # count register per segment reply, None without registers. Reported only, the expected value is unknown
        try:
            for i in range(nseg):
                off = i  # offset in sectors (SEG_SECTORS=1)
                seg = data[i * step:(i + 1) * step]
                _, regs = d._ata(f"DLMC seg {i}/{nseg}", DLMC, feature=3, lba=off << 8, data_out=seg)
                counts.append(regs["count"] if regs else None)
                if i % 256 == 0:
                    log.info("segment %d/%d (%d%%) %.1fs", i, nseg, 100 * i // nseg, time.monotonic() - t0)
                    d.journal_sync()
        except (v.VucError, v.sgio.SgioError) as e:
            # a partly sent image may be partly accepted, so watch the drive as after a full send
            d._journal_line(f"DLMC seg {i}/{nseg} failed: {e}. IDENTIFY series follows, the drive stays powered")
            print(f"segment {i}/{nseg} failed: {e}")
            report(d, counts, post_check(d, time.monotonic()))
            raise
        log.info("sent %d segments in %.1fs, last reply registers %s", nseg, time.monotonic() - t0, regs)
        d.journal_sync()
        answered = post_check(d, time.monotonic())
        report(d, counts, answered)
        log.info("reflash done %s", time.strftime("%T"))
        if not answered:
            raise SystemExit(f"stop: no IDENTIFY answered within {POST_CHECK_S[-1]} s of the last segment")


def report(d: v.Drive, counts: list[int | None], answered: int) -> None:
    """Journal and print the last successful reply count, how many replies differ from it, and how many IDENTIFY answered.

    Informational only. A failed segment's count is in its journal REPLY line.
    """
    last = counts[-1] if counts else None
    other = sum(c is None or c != last for c in counts)
    text = (f"last successful segment reply count {last}, {other} of {len(counts)} successful segment replies "
            "with another count or no registers, "
            f"{answered} of {len(POST_CHECK_S)} IDENTIFY answered")
    d._journal_line(f"reflash end: {text}")
    print(f"{text}. The drive stays powered, see the DLMC REPLY lines in the journal")
    print("after reading the IDENTIFY series the operator does the cold cycle with cycle.py --target any --off-ms 3000. "
          "cycle.py --target satafirm or --target normal and cycle_until() must not be used after a reflash")


def post_check(d: v.Drive, t1: float) -> int:
    """Send IDENTIFY at each of POST_CHECK_S after t1, the end of the last segment. Return how many answered.

    t1 is a time.monotonic() reading. The label shows the real interval. A hung IDENTIFY delays the next one.
    """
    # The commit point of the image is unknown, so never cut power here.
    answered = 0
    for at in POST_CHECK_S:
        time.sleep(max(0.0, t1 + at - time.monotonic()))
        what = f"IDENTIFY {at} s after DLMC (measured {time.monotonic() - t1:.1f} s)"
        try:
            idf, _ = d._ata(what, v.CMD_IDENTIFY, data_in=SECTOR)
        except (v.VucError, v.sgio.SgioError, OSError) as e:
            d._journal_line(f"{what} failed: {e}")
            print(f"{what} failed: {e}")
            continue
        answered += 1
        model2, fw2, _ = v.identity(cast(bytes, idf))
        print(f"{what}: model={model2!r} fw={fw2!r}")
    d.journal_sync()
    return answered


def main() -> None:
    try:
        reflash(parse_args())
    except config.ConfigError as e:
        raise SystemExit(f"error: {e}")


if __name__ == "__main__":
    main()

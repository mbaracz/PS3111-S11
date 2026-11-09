#!/usr/bin/env python3
"""
powercycle.py: host driver for the Powah power-cycle rig (https://github.com/mbaracz/Powah), with PS3111 recovery guards.

Requires: pyserial, root for the sysfs writes.
Env: S11_PORT set to the link given as --by-path, S11_RIG_PORT (default /dev/ttyACM0).
Only drives with a model from config.accepted_models() are detached or queried.
Exit: 0 ok, 1 failed check, 2 rig, serial or config error.

Usage:

    # single power cycle
    sudo S11_PORT=/dev/disk/by-path/<port> ./powercycle.py --by-path <port> cycle

    # acceptance test: 50 cycles, each one verified
    sudo S11_PORT=/dev/disk/by-path/<port> ./powercycle.py --by-path <port> selftest -n 50

    # print the drive identity (model, serial, firmware, LBA count)
    sudo S11_PORT=/dev/disk/by-path/<port> ./powercycle.py --by-path <port> identify
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import subprocess
import sys
import termios
import time
from typing import Literal, TypedDict, cast

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import config  # noqa: E402

try:
    import serial
except ImportError:
    sys.exit("pyserial is required: pip install pyserial")

log = config.get_logger("powercycle")


BY_PATH_DIR = "/dev/disk/by-path"
OFF_MS_MIN, OFF_MS_MAX = 50, 30000  # CYCLE range accepted by the Powah firmware
LINE_MAX = 64  # the Powah firmware splits a longer line into several commands, each with its own reply

# udev names a SATA port pci-<address>-ata-<port> and adds .<target> in its newer links.
BY_PATH_ATA = re.compile(r"pci-([0-9a-fA-F:.]+)-ata-(\d+)(?:\.\d+)*")

# Expected reply per command. A whole match keeps a stale or foreign line from passing for it.
# Older J2-less firmware omits the ROM field.
REPLIES = {"PING": "PONG", "STATE": "OK PWR=[01]( ROM=[01])?", "PWR": "OK", "CYCLE": "OK"}


class HdparmFields(TypedDict, total=False):
    model: str
    serial: str
    firmware: str
    lba: str
    error: str


class SataPort:
    """Target drive addressed by its by-path link. Its identity changes across cycles: PS3111, SATABURN, SATAFIRM."""

    def __init__(self, by_path: str) -> None:
        ata = BY_PATH_ATA.fullmatch(by_path)
        if not ata:
            raise config.ConfigError(f"--by-path {by_path!r}: expected a link name under {BY_PATH_DIR}, "
                                     "pci-<address>-ata-<port>")
        self.by_path = by_path
        self.link = os.path.join(BY_PATH_DIR, by_path)
        if self.link != config.device_port():
            raise config.ConfigError(f"--by-path {by_path!r} does not match S11_PORT={config.device_port()}")
        self.scan_file = self._find_scan_file(*ata.groups())
        # port ataN has link linkN
        self.spd_file = (
            "/sys/class/ata_link/link%s/sata_spd"
            % re.search(r"/ata(\d+)/host", self.scan_file)[1]  # type: ignore[index]
        )

    def _find_scan_file(self, pci: str, port_no: str) -> str:
        """Sysfs scan attribute of the SCSI host behind this port.

        Found from the by-path name, as the link is gone while detached. The N of ata-N is the controller-local port_no.
        """
        found = []
        for attr in glob.glob(f"/sys/bus/pci/devices/{pci}/ata*/ata_port/ata*/port_no"):
            with open(attr) as f:
                if f.read().strip() == port_no:
                    found += glob.glob(attr.split("/ata_port/")[0] + "/host*/scsi_host/host*/scan")
        if len(found) != 1:
            raise config.ConfigError(f"--by-path {self.by_path!r}: {len(found)} SCSI hosts found for this port, expected 1")
        return found[0]

    def present(self) -> bool:
        return os.path.exists(self.link)

    def device(self) -> str | None:
        """Return e.g. /dev/sda, or None."""
        if not self.present():
            return None
        return os.path.realpath(self.link)

    def kname(self) -> str | None:
        dev = self.device()
        return os.path.basename(dev) if dev else None

    def link_up(self) -> bool:
        """Whether the last port reset found a SATA link. sata_spd updates only on a reset, such as a rescan."""
        try:
            with open(self.spd_file) as f:
                return f.read().strip() != "<unknown>"
        except OSError as e:
            raise RigError("%s: cannot read the SATA link state (%s)" % (self.link, e))

    def _require_accepted(self, kname: str) -> None:
        """Raise RigError unless sysfs reports an accepted model. Sends nothing to the disk."""
        try:
            with open("/sys/block/%s/device/model" % kname) as f:
                model = f.read().strip()
        except OSError as e:
            raise RigError("%s -> %s: cannot read the model (%s)" % (self.link, kname, e))
        if not config.model_accepted(model):
            raise RigError("%s -> %s reports model %r, which is not an accepted PS3111 model (check S11_PORT or S11_MODELS)"
                           % (self.link, kname, model))

    def detach(self) -> bool:
        """Detach the device before the power cut. A link reset can otherwise hang the port for over 10 s.

        The delete hits whatever disk the link resolves to. Unaccepted models are refused.
        """
        kname = self.kname()
        if not kname:
            return False
        self._require_accepted(kname)
        path = "/sys/block/%s/device/delete" % kname
        try:
            with open(path, "w") as f:
                f.write("1")
        except OSError as e:
            log.warning("detach failed (%s)", e)
            return False
        for _ in range(50):
            if not self.present():
                return True
            time.sleep(0.05)
        return True

    def rescan(self) -> bool:
        """Rescan the SCSI host of this port only. False if the kernel refused."""
        try:
            with open(self.scan_file, "w") as f:
                f.write("- - -")
        except OSError:
            return False
        return True

    def wait_present(self, timeout: float = 20.0, poll: float = 0.1) -> bool:
        """Waits for the node to appear, repeating the rescan."""
        deadline = time.monotonic() + timeout
        last_rescan = 0.0
        while time.monotonic() < deadline:
            if self.present():
                return True
            now = time.monotonic()
            if now - last_rescan > 1.0:
                self.rescan()
                last_rescan = now
            time.sleep(poll)
        return False

    def wait_ready(self, timeout: float = 20.0) -> bool:
        """Waits until the device can be opened for reading."""
        if not self.wait_present(timeout):
            return False
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            dev = self.device()
            if dev:
                try:
                    fd = os.open(dev, os.O_RDONLY)
                    os.close(fd)
                    return True
                except OSError:
                    pass
            time.sleep(0.1)
        return False

    def identify(self) -> HdparmFields | None:
        """Main hdparm -I fields as a dict, or None without a device. Unaccepted models are refused.

        A failed hdparm gives no model. If hdparm could not run or timed out, the dict is {"error": text}.
        """
        dev = self.device()
        if not dev:
            return None
        self._require_accepted(os.path.basename(dev))
        try:
            out = subprocess.run(
                ["hdparm", "-I", dev],
                capture_output=True, text=True, timeout=15,
            ).stdout
        except (OSError, subprocess.TimeoutExpired) as e:
            return {"error": str(e)}

        # The 28-bit count caps at 2^28 - 1. The later LBA48 line wins.
        fields: dict[str, Literal["model", "serial", "firmware", "lba"]] = {
            "Model Number:": "model",
            "Serial Number:": "serial",
            "Firmware Revision:": "firmware",
            "LBA    user addressable sectors:": "lba",
            "LBA48  user addressable sectors:": "lba",
        }
        result: HdparmFields = {}
        for line in out.splitlines():
            s = line.strip()
            for prefix, key in fields.items():
                if s.startswith(prefix):
                    result[key] = s[len(prefix):].strip()
        return result


class RigError(RuntimeError):
    pass


class Rig:
    def __init__(self, port: str | None = None, timeout: float = 45.0) -> None:
        port = port or config.rig_port()
        self.ser = serial.Serial(port, 115200, timeout=timeout, exclusive=True)
        time.sleep(0.3)
        self.command("PING")

    def __enter__(self) -> Rig:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self.ser.close()

    def command(self, line: str) -> str:
        if len(line) > LINE_MAX:
            raise RigError("command longer than %d characters: %r" % (LINE_MAX, line))
        try:
            self.ser.reset_input_buffer()  # a late reply must not pass for the answer to this command
            self.ser.write((line + "\n").encode())
            self.ser.flush()
        except termios.error as e:  # pyserial does not wrap tcflush/tcdrain errors on a hung-up port
            raise serial.SerialException("%s -> %s" % (line, e))
        resp: str = self.ser.readline().decode(errors="replace").strip()
        if not resp:
            raise RigError("timeout on command %r" % line)
        if resp.startswith("ERR"):
            raise RigError("%s -> %s" % (line, resp))
        if not re.fullmatch(REPLIES.get(line.partition(" ")[0], ""), resp):
            raise RigError("%s -> unexpected reply %r" % (line, resp))
        return resp

    def power_off(self) -> None:
        self.command("PWR OFF")

    def power_on(self) -> None:
        self.command("PWR ON")

    def state(self) -> str:
        return self.command("STATE")

    def _proved_cut(self, port: SataPort, off_ms: int) -> None:
        """PWR OFF, prove the power is off, PWR ON.

        The proof is a rescan. It returns after the port reset, and a still-powered drive then shows a link.
        PWR ON runs even after a failed PWR OFF. The Pico may have run it and lost the reply.
        """
        try:
            self.power_off()
            time.sleep(off_ms / 1000.0)
            if not port.rescan():
                raise RigError("rescan refused, so the power cut cannot be proved (root needed)")
            if port.link_up():
                raise RigError("the SATA link is up with power off, so the relay did not cut power or --off-ms is too short")
        finally:
            self.power_on()

    def cycle(
        self,
        port: SataPort,
        off_ms: int = 1500,
        wait: bool = True,
        timeout: float = 20.0,
        prove: bool = False,
    ) -> str | None:
        """Power cycle, optionally with the _proved_cut() check. Return the device path or None."""
        # an off_ms the Pico would reject must fail before the drive is detached
        if not OFF_MS_MIN <= off_ms <= OFF_MS_MAX:
            raise RigError("off_ms %d outside %d-%d" % (off_ms, OFF_MS_MIN, OFF_MS_MAX))
        self.state()  # a dead rig must fail before the drive is detached
        port.detach()
        try:
            if prove:
                self._proved_cut(port, off_ms)
            else:
                self.command("CYCLE %d" % off_ms)
        except (RigError, serial.SerialException):
            port.rescan()  # the drive is detached and the cycle may not have run
            raise
        if not wait:
            return None
        if not port.wait_ready(timeout):
            return None
        return port.device()


def cmd_cycle(args: argparse.Namespace, rig: Rig, port: SataPort) -> int:
    dev = rig.cycle(port, off_ms=args.off_ms, timeout=args.timeout)
    if dev:
        print("OK: %s" % dev)
        return 0
    print("error: device did not return within %.0f s" % args.timeout, file=sys.stderr)
    return 1


def cmd_identify(args: argparse.Namespace, rig: Rig, port: SataPort) -> int:
    if not port.present():
        print("error: no device at %s" % port.link, file=sys.stderr)
        return 1
    info = port.identify() or {}
    if not info.get("model"):  # hdparm -I without CAP_SYS_RAWIO prints nothing and exits 0
        print("error: hdparm -I on %s: %s" % (port.link, info.get("error", "no model in its reply (it needs CAP_SYS_RAWIO)")),
              file=sys.stderr)
        return 1
    for k in ("model", "serial", "firmware", "lba"):
        print("%-10s %s" % (k + ":", info.get(k, "-")))
    return 0


def cmd_selftest(args: argparse.Namespace, rig: Rig, port: SataPort) -> int:
    """Acceptance test: N cycles, each with a proved power cut and a verified return.

    A failed cut proof aborts the run. It passes only with zero misses.
    """
    fails = []
    times = []
    for i in range(1, args.n + 1):
        rig.cycle(port, off_ms=args.off_ms, wait=False, prove=True)
        t0 = time.monotonic()  # return time counts from PWR ON at the end of the proved cut
        dev = port.device() if port.wait_ready(args.timeout) else None
        dt = time.monotonic() - t0
        if dev:
            if not port.link_up():  # a port always reading <unknown> would pass any relay
                raise RigError("the drive returned but its port reports no link, so the power cut cannot be proved")
            times.append(dt)
            print("  %3d/%d  OK   %s  %.2fs" % (i, args.n, dev, dt))
        else:
            fails.append(i)
            print("  %3d/%d  FAIL  no device after %.1fs" % (i, args.n, dt))
        time.sleep(args.settle)

    print()
    if times:
        print("return time: min %.2fs  avg %.2fs  max %.2fs"
              % (min(times), sum(times) / len(times), max(times)))
    if fails:
        print("FAILED: %d/%d misses (cycles: %s)"
              % (len(fails), args.n, ", ".join(map(str, fails))))
        print("increase --off-ms and retry, then check the bleeder and that 3.3 V is truly open")
        return 1
    print("PASSED: %d/%d" % (args.n, args.n))
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--port", default=config.rig_port(), help="Pico serial port")
    p.add_argument("--by-path", required=True,
                   help="name under /dev/disk/by-path, pci-<address>-ata-<port>")
    p.add_argument("--off-ms", type=int, default=1500, help="power-off interval")
    p.add_argument("--timeout", type=float, default=20.0, help="wait for the device to return")

    sub = p.add_subparsers(dest="action", required=True)
    sub.add_parser("cycle").set_defaults(func=cmd_cycle)

    sub.add_parser("identify").set_defaults(func=cmd_identify)

    st = sub.add_parser("selftest")
    st.add_argument("-n", type=int, default=50)
    st.add_argument("--settle", type=float, default=0.5)
    st.set_defaults(func=cmd_selftest)

    args = p.parse_args()

    if os.geteuid() != 0:
        print("warning: without root, detach and rescan will not work", file=sys.stderr)

    try:
        port = SataPort(args.by_path)
        with Rig(args.port) as rig:
            return cast(int, args.func(args, rig, port))
    except RigError as e:
        print("rig error: %s" % e, file=sys.stderr)
        return 2
    except serial.SerialException as e:
        print("serial port error: %s" % e, file=sys.stderr)
        return 2
    except config.ConfigError as e:
        print("error: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

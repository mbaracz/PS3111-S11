#!/usr/bin/env python3
"""Offline test of powercycle.py, rig_corsair.py and cycle.py with a fake rig, sysfs, SG_IO, hdparm and clock."""
from __future__ import annotations

import contextlib
import errno
import io
import os
import re
import subprocess
import sys
import termios
from collections.abc import Callable, Iterator
from typing import IO, Any, cast
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import config  # noqa: E402
import cycle  # noqa: E402
import powercycle as pc  # noqa: E402
import rig_corsair as rc  # noqa: E402
import s11vuc as v  # noqa: E402

TARGET = "pci-0000:bb:00.0-ata-1"
LINK = "/dev/disk/by-path/" + TARGET
NODE = "/dev/sdz"
MODEL = "/sys/block/sdz/device/model"
DELETE = "/sys/block/sdz/device/delete"
SCAN = "/sys/bus/pci/devices/0000:bb:00.0/ata3/host2/scsi_host/host2/scan"
SPD = "/sys/class/ata_link/link3/sata_spd"
STATUS = "/proc/self/status"
RAWIO_STATUS = "Name:\tpython3-rawio\nCapInh:\t0000000000000000\nCapEff:\t0000000000020000\n"  # CAP_SYS_RAWIO alone
OUTPUT = "/nonexistent/s11-output"  # fake S11_OUTPUT, the fakes create no directory and write no journal

# Two controllers: port_no 1 appears twice and the target's port_no differs from its global ata number.
PORTS = (
    ("0000:aa:00.0", 1, 1, 0),
    ("0000:aa:00.0", 2, 2, 1),
    ("0000:bb:00.0", 3, 1, 2),
    ("0000:bb:00.0", 4, 2, 3),
)

ROM_STATE = "OK PWR=1 ROM=0"  # STATE reply of the Powah firmware
HDPARM = "\tModel Number:       SATAFIRM   S11\n\tLBA    user addressable sectors:       40961\n"  # real hdparm -I format
# What an IDENTIFY gets before the link is back (error 0x01, sense 03/13/00).
RESET_ERROR = bytes([0xF0, 0, 0x03, 0x01, 0x50, 0x40, 0x01, 10, 0, 0x01, 0, 0, 0x13, 0x00]) + bytes(4)


def identify_data(model: str | bytes) -> bytes:
    """IDENTIFY data with the given model, or the given raw bytes."""
    if isinstance(model, bytes):
        return model
    field = model.ljust(40).encode()
    data = bytearray(512)
    data[54:94] = b"".join(field[i:i + 2][::-1] for i in range(0, 40, 2))
    return bytes(data)


class SysWrite(io.StringIO):
    """Write to a sysfs attribute. It takes effect when the file closes."""

    def __init__(self, effect: Callable[[], None]) -> None:
        super().__init__()
        self.effect = effect

    def __exit__(self, *exc: object) -> None:
        self.effect()
        return super().__exit__(*exc)


class Journal(io.StringIO):
    """Fake command journal. Each flush records its contents."""

    def __init__(self, world: World) -> None:
        super().__init__()
        self.world, self.flushed = world, ""
        world.journal_files.append(self)

    def flush(self) -> None:
        self.flushed = self.getvalue()

    def fileno(self) -> int:
        return self.world.journal_files.index(self)


class World:
    """A drive behind a relay, as the host sees it through the fakes.

    A rescan takes eh seconds and sets sata_spd to speed if the drive is powered, else <unknown>.
    A powered drive's node appears probe seconds after a rescan.
    """

    denied: str | None
    journal_files: list[Journal]
    synced: list[tuple[str, list[str]]]
    identify: list[str | bytes | None]
    ata: list[int]

    def __init__(
        self,
        relay_ok: bool = True,
        eh: float = 0.0,
        probe: float = 0.0,
        speed: str = "6.0 Gbps",
    ) -> None:
        self.relay_ok = relay_ok
        self.on = True
        self.node = True
        self.scan_refused = False
        self.eh = eh
        self.probe = probe
        self.probe_left: float | None = None
        self.now = 0.0
        self.speed = speed
        self.scans: list[str] = []
        self.sent: list[str] = []
        self.ran: list[list[str]] = []
        self.replies: dict[str, str] = {}
        self.tty_calls = 0
        self.hangup_at: int | None = None
        self.hdparm: str | Exception = HDPARM
        self.hdparm_rc = 0
        self.files: dict[str, str | None] = {MODEL: "SATAFIRM   S11\n", STATUS: RAWIO_STATUS}
        self.node_readable, self.denied = True, None  # denied: "open" or "ioctl", where the node refuses this process
        self.denied_opens = 0  # EACCES opens before the node lets this process in, as before udev
        # Journal paths opened in OUTPUT, and the OSError output_dir() or the journal open should raise.
        self.journals: list[str] = []
        self.makedirs_error: OSError | None = None
        self.journal_error: OSError | None = None
        # Journal files, and per fsync the flushed text and the rig commands sent so far.
        self.journal_files, self.synced = [], []
        # IDENTIFY replies to give before the model in sysfs: a model, raw data or None for a reset error.
        self.identify, self.ata = [], []
        for pci, ata, no, host in PORTS:
            self.files[f"/sys/bus/pci/devices/{pci}/ata{ata}/ata_port/ata{ata}/port_no"] = f"{no}\n"
            self.files[f"/sys/bus/pci/devices/{pci}/ata{ata}/host{host}/scsi_host/host{host}/scan"] = ""
            self.files[f"/sys/class/ata_link/link{ata}/sata_spd"] = speed + "\n"

    def sleep(self, seconds: float) -> None:
        self.now += seconds
        if self.probe_left is not None:
            self.probe_left -= seconds
            if self.probe_left <= 0:
                self.node, self.probe_left = True, None

    def scan(self, path: str) -> None:
        self.scans.append(path)
        self.now += self.eh
        powered = self.on or not self.relay_ok
        self.files[SPD] = (self.speed if powered else "<unknown>") + "\n"
        if self.probe_left is None and powered:
            self.probe_left = self.probe
        self.sleep(0)

    def delete(self) -> None:
        self.node = False

    def run(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.ran.append(argv)
        if isinstance(self.hdparm, Exception):
            raise self.hdparm
        return subprocess.CompletedProcess(argv, self.hdparm_rc, stdout=self.hdparm)

    def open(self, real_open: Callable[..., IO[Any]]) -> Callable[..., IO[Any]]:
        def fake_open(path: str, mode: str = "r", *args: object, **kwargs: object) -> IO[Any]:
            if str(path).startswith(OUTPUT + "/"):
                assert mode == "a", (path, mode)
                if self.journal_error:
                    raise self.journal_error
                self.journals.append(path)
                return Journal(self)
            if not str(path).startswith(("/sys/", "/dev/", STATUS)):
                return real_open(path, mode, *args, **kwargs)
            if "w" not in mode:
                if self.files.get(path) is None:
                    raise FileNotFoundError(path)
                return io.StringIO(self.files[path])
            if path == DELETE:
                return SysWrite(self.delete)
            if self.scan_refused:
                raise PermissionError(path)
            assert path.endswith("/scan") and path in self.files, path
            return SysWrite(lambda: self.scan(path))
        return fake_open


class FakeSg:
    """SG_IO on the target node. It answers IDENTIFY from the world."""

    def __init__(self, world: World, path: str, timeout_ms: int) -> None:
        assert path == NODE, path
        self.world = world
        if world.denied == "open" or world.denied_opens:
            world.denied_opens = max(0, world.denied_opens - 1)
            raise PermissionError(errno.EACCES, "Permission denied", path)

    def execute(
        self,
        cdb: bytes,
        direction: int,
        data: bytes = b"",
        in_len: int = 0,
    ) -> v.sgio.Result:
        self.world.ata.append(cdb[14])
        if self.world.denied == "ioctl":
            raise PermissionError(errno.EPERM, "Operation not permitted")
        answer = (
            self.world.identify.pop(0)
            if self.world.identify
            else cast(str, self.world.files[MODEL]).strip()
        )
        if answer is None:
            return v.sgio.Result(0x02, RESET_ERROR, bytes(in_len), 0, 8)
        return v.sgio.Result(0, b"", identify_data(answer), 0, 0)

    def close(self) -> None:
        pass


class FakeSerial:
    """Serial protocol of the older J2-less firmware (STATE without ROM), on top of a World."""

    def __init__(
        self,
        world: World,
        port: str,
        baud: int,
        timeout: float | None = None,
        exclusive: bool = False,
    ) -> None:
        assert exclusive, "the port must be opened exclusively"
        self.world, self.pending = world, b""

    def tty_call(self) -> None:
        """tcflush or tcdrain. On a hung-up port they raise a bare termios.error through pyserial."""
        if self.world.tty_calls == self.world.hangup_at:
            raise termios.error(errno.EIO, "Input/output error")
        self.world.tty_calls += 1

    def reset_input_buffer(self) -> None:
        self.tty_call()
        self.pending = b""

    def write(self, data: bytes) -> None:
        world, line = self.world, data.decode().strip()
        world.sent.append(line)
        if line == "PING":
            reply = "PONG"
        elif line == "STATE":
            reply = "OK PWR=%d" % world.on
        else:
            reply = "OK"
            # An accepted command runs even if its reply is lost or garbled.
            if not world.replies.get(line, "").startswith("ERR"):
                world.on = line != "PWR OFF"
        self.pending += world.replies.get(line, reply).encode() + b"\r\n"

    def flush(self) -> None:
        self.tty_call()

    def readline(self) -> bytes:
        line, _, self.pending = self.pending.partition(b"\n")
        return line

    def close(self) -> None:
        pass


@contextlib.contextmanager
def fakes(world: World) -> Iterator[None]:
    """Routes every sysfs, node, SG_IO, serial and clock access to the world."""
    def fake_glob(pattern: str) -> list[str]:
        rx = re.escape(pattern).replace(r"\*", "[^/]*")
        return sorted(p for p in world.files if re.fullmatch(rx, p))

    def fake_os_open(path: str, flags: int) -> int:
        assert path == NODE, path
        if world.denied_opens:
            world.denied_opens -= 1
            raise PermissionError(errno.EACCES, "Permission denied", path)
        return -1

    def fake_makedirs(path: str, mode: int = 0o777, exist_ok: bool = False) -> None:
        assert path == OUTPUT, path  # a test must leave no directory behind, such as ./ps3111-output
        if world.makedirs_error:
            raise world.makedirs_error

    exists = os.path.exists
    realpath = os.path.realpath
    access = os.access
    patches = (
        mock.patch.dict(os.environ, {"S11_PORT": LINK, "S11_OUTPUT": OUTPUT, "S11_RIG_PORT": os.devnull}),
        mock.patch("os.makedirs", fake_makedirs),
        mock.patch("builtins.open", world.open(open)),
        mock.patch("glob.glob", fake_glob),
        mock.patch("os.path.exists", lambda p: world.node if p in (LINK, NODE) else exists(p)),
        mock.patch("os.access", lambda p, mode: world.node_readable if p == NODE else access(p, mode)),
        mock.patch("os.path.realpath", lambda p: NODE if p == LINK else realpath(p)),
        mock.patch("os.open", fake_os_open),
        mock.patch("os.close", lambda fd: None),
        mock.patch("os.fsync", lambda fd: world.synced.append((world.journal_files[fd].flushed, list(world.sent)))),
        mock.patch("subprocess.run", world.run),
        mock.patch("time.time", lambda: world.now + 1.8e9),  # far from the monotonic clock, as on a host
        mock.patch("time.monotonic", lambda: world.now),
        mock.patch.object(v.sgio, "SgDevice", lambda *a: FakeSg(world, *a)),
        mock.patch.object(v.Drive, "_journal_line", lambda self, text: None),
        mock.patch("time.sleep", world.sleep),
        mock.patch("serial.Serial", lambda *a, **k: FakeSerial(world, *a, **k)),
    )
    for patch in patches:
        patch.start()
    try:
        yield
    finally:
        for patch in reversed(patches):
            patch.stop()


def cli(world: World, *action: str) -> tuple[int, str]:
    """Runs a powercycle.py command and returns its exit code and output."""
    out = io.StringIO()
    argv = ["powercycle.py", "--by-path", TARGET, *action]
    with (
        fakes(world),
        mock.patch("sys.argv", argv),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(out),
    ):
        return pc.main(), out.getvalue()


def run_selftest(world: World) -> tuple[int, str]:
    """Runs the selftest command and returns its exit code and output."""
    return cli(world, "selftest", "-n", "3", "--settle", "0")


def refused(fn: Callable[[], object], error: type[BaseException], text: str = "") -> bool:
    """Whether fn raises the given error with the given text."""
    try:
        fn()
    except error as e:
        return text in str(e)
    return False


def test_host_of_port() -> None:
    world = World()
    with fakes(world):
        port = pc.SataPort(TARGET)
        assert (port.scan_file, port.spd_file) == (SCAN, SPD)
        assert port.link_up()
        world.files[SPD] = None
        assert refused(port.link_up, pc.RigError, "link state")
        for name in (TARGET + ".0", "pci-0000:bb:00.0-ata-2", "pci-0000:aa:00.0-ata-1"):
            os.environ["S11_PORT"] = "/dev/disk/by-path/" + name
            assert pc.SataPort(name).scan_file != ""
        bad_ports = [
            "pci-0000:bb:00.0-ata-9",
            "pci-0000:cc:00.0-ata-1",
            "pci-0000:bb:00.0-usb-0:1:1.0-scsi-0:0:0:0",
            "../sda",
            "",
        ]
        for name in bad_ports:
            os.environ["S11_PORT"] = "/dev/disk/by-path/" + name
            assert refused(lambda: pc.SataPort(name), config.ConfigError), name
        os.environ["S11_PORT"] = LINK
        assert refused(lambda: pc.SataPort("pci-0000:aa:00.0-ata-1"), config.ConfigError, "S11_PORT")
        world.files[SCAN.replace("host2", "host9")] = ""
        assert refused(lambda: pc.SataPort(TARGET), config.ConfigError, "2 SCSI hosts")


def test_selftest() -> None:
    world = World()
    code, out = run_selftest(world)
    assert code == 0 and "PASSED: 3/3" in out, out
    assert "return time: min 0.10s" in out, out  # counted from PWR ON, excluding the off time and the proof
    assert world.sent.count("PWR OFF") == world.sent.count("PWR ON") == 3 and world.on
    assert set(world.scans) == {SCAN}

    # A plain cycle cannot detect a dead relay: the rescan brings the node back.
    world = World(relay_ok=False)
    with fakes(world), pc.Rig() as rig:
        assert rig.cycle(pc.SataPort(TARGET)) == NODE
    code, out = run_selftest(world)
    assert code == 2 and "did not cut power" in out and "PASSED" not in out, out
    assert world.sent[-1] == "PWR ON"

    # The verdict on a dead relay must not depend on when the node of the powered drive appears.
    timings = [
        (0.1, 4.9),
        (0.1, 5.01),
        (0.1, 60.0),
        (0.8, 2.0),
        (1.0, 0.5),
        (2.0, 0.3),
        (2.5, 0.15),
        (6.0, 0.1),
    ]
    for eh, probe in timings:
        world = World(relay_ok=False, eh=eh, probe=probe)
        code, out = run_selftest(world)
        assert code == 2 and "did not cut power" in out and "PASSED" not in out, (eh, probe, out)
        assert world.sent[-1] == "PWR ON"
    code, out = run_selftest(World(eh=1.0, probe=0.5))
    assert code == 0 and "PASSED: 3/3" in out, out

    # A port never reporting a link passes the proof with any relay. The return of the drive must expose it.
    code, out = run_selftest(World(relay_ok=False, speed="<unknown>"))
    assert code == 2 and "cannot be proved" in out and "PASSED" not in out, out

    # A drive never returning has no link either. That is a miss, and the run goes on.
    code, out = run_selftest(World(probe=1000.0, speed="<unknown>"))
    assert code == 1 and "FAIL  no device after 20.0s" in out and "FAILED: 3/3 misses" in out, out
    assert "cannot be proved" not in out, out

    world = World()
    world.scan_refused = True
    code, out = run_selftest(world)
    assert code == 2 and "root needed" in out and "PASSED" not in out, out
    assert world.sent[-1] == "PWR ON"

    # A failed PWR OFF, rejected or run with its reply lost, must not leave the drive off or detached.
    for reply, text in (("ERR busy", "ERR busy"), ("garbled", "unexpected reply"), ("", "timeout")):
        world = World()
        world.replies["PWR OFF"] = reply
        code, out = run_selftest(world)
        assert (
            code == 2
            and text in out
            and world.on
            and world.node
            and world.sent[-1] == "PWR ON"
        ), out


def test_wait_ready() -> None:
    # A node that stays closed past the timeout is a miss, even one that would open later.
    world = World()
    world.denied_opens = 1000
    with fakes(world):
        assert not pc.SataPort(TARGET).wait_ready(5.0) and 5.0 <= world.now < 5.2, world.now


def test_wall_clock_step() -> None:
    # An NTP step back of the wall clock must not stop the rescans: here only a later rescan finds the drive.
    class LateDrive(World):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if self.now >= 1000.3:  # powers up after the first rescan
                self.on = True

    world = LateDrive()
    world.now = 1000.0  # monotonic, a host's uptime: the first rescan comes at once
    world.on = False
    world.node = False

    def wall_clock() -> float:
        return 1.8e9 + world.now - (3600 if world.now >= 1000.2 else 0)  # stepped back an hour 0.2 s in

    with fakes(world), mock.patch("time.time", wall_clock):
        assert pc.SataPort(TARGET).wait_present(20.0), (world.now, world.scans)


def test_hangup() -> None:
    # A hang-up can hit any tty call, so each one is tried on both kinds of cycle.
    for action in (("cycle",), ("selftest", "-n", "1", "--settle", "0")):
        clean = World()
        assert cli(clean, *action)[0] == 0
        for call in range(clean.tty_calls):
            world = World()
            world.hangup_at = call
            code, out = cli(world, *action)
            assert code == 2 and "serial port error" in out, (action, call, out)
            assert world.node or (world.scans and not world.on), (action, call, out)  # a powered drive comes back


def test_replies() -> None:
    world = World()
    with fakes(world), pc.Rig() as rig:
        assert (
            rig.command("PING"),
            rig.state(),
            rig.command("PWR OFF"),
            rig.state(),
            rig.command("CYCLE 100"),
        ) == ("PONG", "OK PWR=1", "OK", "OK PWR=0", "OK")
        wrong_replies = [
            ("PING", "OK"),
            ("STATE", "PONG"),
            ("STATE", "OK"),
            ("STATE", "OK PWR=2"),
            ("STATE", "OK PWR=1 ROM=2"),
            ("STATE", "OK PWR=1 ROM="),
            ("STATE", "OK ROM=0"),
            ("PWR OFF", "PONG"),
            ("PWR ON", "OK PWR=1"),
            ("CYCLE 100", "OKAY"),
            ("ROMBOOT", "OK"),
        ]
        for line, wrong in wrong_replies:
            world.replies[line] = wrong
            assert refused(
                lambda: rig.command(line),
                pc.RigError,
                "unexpected reply",
            ), (line, wrong)
            del world.replies[line]
        world.replies["STATE"] = ROM_STATE
        assert rig.state() == ROM_STATE
        del world.replies["STATE"]
        rig.ser.pending = b"PONG\r\n"  # a late reply left in the buffer
        assert rig.state() == "OK PWR=1"
        sent = len(world.sent)
        assert refused(lambda: rig.command("CYCLE " + "0" * 59), pc.RigError, "longer")  # 65 characters
        assert len(world.sent) == sent
        assert rig.command("CYCLE " + "0" * 58) == "OK"  # 64 characters
    world = World()
    world.replies["PING"] = "OK"
    with fakes(world):
        assert refused(pc.Rig, pc.RigError, "unexpected reply")


def test_rom_field() -> None:
    # STATE is read before detach, so the ROM field must pass in both kinds of cycle.
    for action in (("cycle",), ("selftest", "-n", "1", "--settle", "0")):
        world = World()
        world.replies["STATE"] = ROM_STATE
        code, out = cli(world, *action)
        assert code == 0 and world.on and world.node, (action, out)


def test_identify() -> None:
    world = World()
    code, out = cli(world, "identify")
    assert code == 0 and "SATAFIRM   S11" in out and world.ran == [["hdparm", "-I", NODE]], out
    assert "lba:       40961\n" in out, out

    # Above 2^28 - 1 sectors the 28-bit line caps, so the count comes from the LBA48 line.
    world = World()
    world.hdparm = ("\tModel Number:       SATAFIRM   S11\n\tLBA    user addressable sectors:   268435455\n"
                    "\tLBA48  user addressable sectors:   468862128\n")
    code, out = cli(world, "identify")
    assert code == 0 and "lba:       468862128\n" in out, out

    world = World()
    world.files[MODEL] = "Any Brand\n"
    with mock.patch.dict(os.environ, {"S11_MODELS": "Any Brand"}):
        code, out = cli(world, "identify")
    assert code == 0 and world.ran, out

    # A failed hdparm must be an error. Without CAP_SYS_RAWIO -I prints nothing and exits 0.
    hdparm_failures: list[tuple[str | Exception, int, str]] = [
        (FileNotFoundError(errno.ENOENT, "No such file or directory", "hdparm"), 0, "No such file"),
        (subprocess.TimeoutExpired("hdparm", 15), 0, "timed out"),
        ("", 1, "no model"),
        ("", 0, "no model"),
        ("\tSerial Number:   X\n", 0, "no model"),
        ("\tModel Number:\n", 0, "no model"),
    ]
    for reply, hdparm_rc, text in hdparm_failures:
        world = World()
        world.hdparm, world.hdparm_rc = reply, hdparm_rc
        code, out = cli(world, "identify")
        assert (
            code == 1
            and "error: hdparm -I on " + LINK in out
            and text in out
            and "model:" not in out
        ), (reply, hdparm_rc, out)

    # The link can resolve to another disk, so a foreign or unreadable model stops hdparm and the delete.
    for action in ("identify", "cycle"):
        for model, text in (("Any Brand\n", "Any Brand"), ("\n", "reports model ''"), (None, "cannot read the model")):
            world = World()
            world.files[MODEL] = model
            code, out = cli(world, action)
            assert (
                code == 2
                and text in out
                and world.node
                and not world.scans
                and not world.ran
            ), (action, model, out)


def test_corsair_adapter() -> None:
    world = World()
    with fakes(world), rc.RigC() as r:
        assert r.rig.command("STATE") == "OK PWR=1"
        assert r.cycle(off_ms=100) == "satafirm"
        world.replies["STATE"] = ROM_STATE
        assert r.rig.command("STATE") == ROM_STATE


def test_missing_rig_port() -> None:
    # cycle.py, rig_corsair.py and ftl_checkpoint_diag.py open the rig through RigC.
    # A missing port stops them there, before a serial port is opened.
    missing = "/nonexistent/ttyACM9"
    with (
        fakes(World()),
        mock.patch.dict(os.environ, S11_RIG_PORT=missing),
        mock.patch("serial.Serial", side_effect=AssertionError("serial port opened")),
    ):
        assert refused(rc.RigC, SystemExit, f"rig serial port {missing} not found, connect the rig"), missing


def test_mode_now() -> None:
    # sysfs keeps PS3111 after load-burner, so the mode comes from IDENTIFY, with a cycle and without one.
    world = World()
    world.files[MODEL] = "PS3111\n"
    world.identify = ["SATABURN   SB", "SATABURN   SB"]
    with fakes(world), rc.RigC() as r:
        assert (
            rc.mode_now() == "burner"
            and r.cycle() == "burner"
            and world.ata == [v.CMD_IDENTIFY] * 2
        )

    # A reset error and an empty or zero model give a retry, so the IDENTIFY after them decides.
    for answers in ([None], [bytes(512)], [""], [None, bytes(512), None]):
        world = World()
        world.files[MODEL] = "PS3111\n"
        world.identify = list(answers)
        with fakes(world):
            assert rc.mode_now() == "rom" and len(world.ata) == len(answers) + 1, answers
            assert world.now < rc.MODE_WAIT_S, answers

    # The deadline must leave room for a model change.
    assert rc.MODE_WAIT_S >= 10, rc.MODE_WAIT_S

    # A drive failing or giving a zero model at every try reads as absent at the deadline. It never reads as '?()'.
    for answer in (None, bytes(512)):
        world = World()
        world.identify = [answer] * 10000
        with fakes(world):
            assert (
                rc.mode_now() == ""
                and rc.MODE_WAIT_S - rc.MODE_POLL_S <= world.now < rc.MODE_WAIT_S
            ), answer
            assert len(world.ata) <= rc.MODE_WAIT_S / rc.MODE_RETRY_S + 1, len(world.ata)

    # The model gate and the S11_PORT check come before any command.
    for model in ("ST4000VN006-3CW1\n", "\n", None):
        world = World()
        world.files[MODEL] = model
        with fakes(world):
            mode = rc.mode_now()
        assert (
            mode == ("?(ST4000VN006-3CW1)" if model == "ST4000VN006-3CW1\n" else "")
            and not world.ata
        ), (model, mode)
    world = World()
    with fakes(world), mock.patch.dict(os.environ, {"S11_PORT": NODE}):
        assert refused(rc.mode_now, config.ConfigError, "by-path") and not world.ata


def cycle_tool(
    world: World,
    models: str,
    target: str = "normal",
) -> tuple[int | str | None, list[int]]:
    """Runs cycle.py with three tries and returns its exit code or refusal, and the number of commands sent before each warning."""
    warned = []
    argv = ["cycle.py", "--target", target, "--tries", "3"]
    with (
        fakes(world),
        mock.patch.dict(os.environ, {"S11_MODELS": models, "S11_RIG_PORT": os.devnull}),
        mock.patch("sys.argv", argv),
        mock.patch.object(rc.log, "warning", lambda *a: warned.append(len(world.sent))),
    ):
        try:
            return cycle.main(), warned
        except SystemExit as e:
            return e.code, warned


def test_abbreviated_models() -> None:
    # A prefix or a variant of a mode model is not a normal-mode model. Both gates stop it before a cycle.
    for models in ("SATAFIRM", "SATABURN", "SATAFIRM  S", "SATA", "PS", "SATAFIRM   S11 X", "SATABURN   SB1"):
        world = World()
        code, warned = cycle_tool(world, models)
        assert (
            "needs the model" in cast(str, code)
            and not world.sent
            and not warned
        ), (models, code)
        with fakes(world), mock.patch.dict(os.environ, S11_MODELS=models), rc.RigC() as r:
            assert refused(
                lambda: r.cycle_until("normal"),
                config.ConfigError,
                "needs the model",
            ), models
        assert world.sent == ["PING"], models

    # Any other short entry can be a whole model, so it gets a warning before the first command and stays valid.
    world = World()
    world.files[MODEL] = "Any Brand  Model\n"
    assert cycle_tool(world, "Any Brand  Mode")[1] == [0]
    world = World()
    world.files[MODEL] = "Any Brand\n"
    assert cycle_tool(world, "Any Brand") == (0, [0])
    with (
        fakes(world),
        mock.patch.dict(os.environ, S11_MODELS="Any Brand"),
        rc.RigC() as r,
        mock.patch.object(rc.log, "warning") as warning,
    ):
        assert r.cycle_until("normal") == "normal" and warning.call_count == 1

    # An entry with at least the 16 characters sysfs keeps needs no warning.
    for models in ("Any Brand  Model", "Any Brand  Model 120GB SSD"):
        world = World()
        world.files[MODEL] = "Any Brand  Model\n"
        assert cycle_tool(world, models) == (0, []), models


def test_unknown_model() -> None:
    # An abbreviated entry or a foreign disk gives an unknown model. Both loops stop at the first one.
    unknown_models = [
        ("normal", "Any Brand", "Any Brand  Model"),
        ("normal", "Any Brand  Model", "Foreign Disk"),
        ("satafirm", "", "Any Brand  Model"),
    ]
    for target, models, model in unknown_models:
        world = World()
        world.files[MODEL] = model + "\n"
        code = cycle_tool(world, models, target)[0]
        assert (
            repr(model) in cast(str, code)
            and world.sent == ["PING", "CYCLE 3000"]
            and world.on
        ), (target, model, code, world.sent)
        world = World()
        world.files[MODEL] = model + "\n"
        with fakes(world), mock.patch.dict(os.environ, S11_MODELS=models), rc.RigC() as r:
            assert refused(
                lambda: r.cycle_until(target),
                SystemExit,
                repr(model),
            ), (target, model)
        assert world.sent == ["PING", "CYCLE 1500"] and world.on, (target, model, world.sent)

    # With no target the tool only reports the mode, so the same read is a success.
    world = World()
    world.files[MODEL] = "Any Brand  Model\n"
    assert (
        cycle_tool(world, "", "any") == (0, [])
        and world.sent == ["PING", "CYCLE 3000"]
    ), world.sent

    # A known mode can change at the next boot, so both loops go on through it.
    for model in ("SATAFIRM   S11\n", "SATABURN SB\n", "PS3111\n"):
        world = World()
        world.files[MODEL] = model
        assert (
            cycle_tool(world, "Any Brand") == (1, [0])
            and world.sent.count("CYCLE 3000") == 3
        ), model
        with fakes(world), mock.patch.dict(os.environ, S11_MODELS="Any Brand"), rc.RigC() as r:
            r.cycle_until("normal", tries=3)
        assert world.sent.count("CYCLE 1500") == 3, model

    # No model by the deadline may be a model change in progress. Both loops stop and leave the drive alone.
    for target in ("normal", "satafirm"):
        world = World()
        world.files[MODEL] = None
        code = cycle_tool(world, "Any Brand", target)[0]
        assert (
            "stays powered" in cast(str, code)
            and "journal" in cast(str, code)
            and world.sent == ["PING", "CYCLE 3000"]
        ), (target, code, world.sent)
        assert world.on and world.node and not world.scans, target
        world = World()
        world.files[MODEL] = None
        with fakes(world), mock.patch.dict(os.environ, S11_MODELS="Any Brand"), rc.RigC() as r:
            assert refused(
                lambda: r.cycle_until(target, tries=3),
                SystemExit,
                "stays powered",
            ), target
        assert (
            world.sent == ["PING", "CYCLE 1500"]
            and world.on
            and world.node
            and not world.scans
        ), (target, world.sent)
    world = World()
    world.files[MODEL] = None
    assert (
        cycle_tool(world, "", "any") == (0, [])
        and world.sent == ["PING", "CYCLE 3000"]
    ), world.sent


def test_access() -> None:
    # Without CAP_SYS_RAWIO or node read access every cycle path exits before its power cut.
    denials = [
        (RAWIO_STATUS.replace("20000", "00000"), True, "CAP_SYS_RAWIO"),
        (RAWIO_STATUS, False, "read access"),
    ]
    for status, readable, text in denials:
        world = World()
        world.files[STATUS], world.node_readable = status, readable
        code = cycle_tool(world, "", "satafirm")[0]
        assert (
            isinstance(code, str)
            and text in code
            and world.sent == ["PING"]
            and not world.ata
        ), (text, code, world.sent)
        with fakes(world), rc.RigC() as r:
            assert (
                refused(r.cycle, SystemExit, text)
                and refused(lambda: r.cycle_until("satafirm"), SystemExit, text)
            ), text
        assert world.sent == ["PING"] * 2 and not world.ata, (text, world.sent)

    # mode_now() journals its IDENTIFY, so an S11_OUTPUT this user cannot write or create stops the cycle first.
    errors = (
        PermissionError(errno.EACCES, "Permission denied", OUTPUT),
        NotADirectoryError(errno.ENOTDIR, "Not a directory", OUTPUT),
        OSError(errno.EROFS, "Read-only file system", OUTPUT),
    )
    for where, error in ((w, e) for w in ("journal_error", "makedirs_error") for e in errors):
        world = World()
        setattr(world, where, error)
        code = cycle_tool(world, "", "satafirm")[0]
        assert (
            isinstance(code, str)
            and "command journal" in code
            and world.sent == ["PING"]
            and not world.ata
        ), (where, code)
        with fakes(world), rc.RigC() as r:
            assert (
                refused(r.cycle, SystemExit, "S11_OUTPUT")
                and world.sent == ["PING"] * 2
                and not world.ata
            ), where

    # The check opens the journal s11vuc.Drive uses, and a creatable output dir passes.
    # The CYCLE line is fsync-ed there before the rig gets the command.
    world = World()
    with fakes(world), rc.RigC() as r:
        assert r.cycle() == "satafirm" and world.sent == ["PING", "CYCLE 1500"], world.sent
        with v.Drive() as d:
            assert world.journals == [d._journal_path] * 2, world.journals
    assert len(world.synced) == 1 and world.synced[0][1] == ["PING"], world.synced
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d /dev/sdz \(rig\) CYCLE 1500\n", world.synced[0][0]), world.synced

    # A missing node can come back after the cycle, so it passes the check and mode_now() waits for it.
    world = World()
    world.node = world.node_readable = False
    with fakes(world), rc.RigC() as r:
        assert r.cycle() == "" and world.sent == ["PING", "CYCLE 1500"], world.sent

    # EPERM on SG_IO ends mode_now() at the first try. EACCES on a node staying closed ends it at the deadline.
    for denied in ("open", "ioctl"):
        world = World()
        world.denied = denied
        with fakes(world):
            assert refused(rc.mode_now, SystemExit, "python3-rawio"), denied
        assert (
            (world.now == 0) == (denied == "ioctl")
            and world.now < rc.MODE_WAIT_S
        ), (denied, world.now)
        assert len(world.ata) == (denied == "ioctl"), (denied, world.ata)
    # A node opening after a few EACCES, as before udev, gives the mode.
    world = World()
    world.denied_opens = 2
    with fakes(world):
        assert (
            rc.mode_now() == "satafirm"
            and 0 < world.now < rc.MODE_WAIT_S
            and world.ata == [v.CMD_IDENTIFY]
        ), (world.now, world.ata)


def main() -> None:
    test_host_of_port()
    test_selftest()
    test_wait_ready()
    test_wall_clock_step()
    test_hangup()
    test_replies()
    test_rom_field()
    test_identify()
    test_corsair_adapter()
    test_missing_rig_port()
    test_mode_now()
    test_abbreviated_models()
    test_unknown_model()
    test_access()
    print("selftest OK")


if __name__ == "__main__":
    main()

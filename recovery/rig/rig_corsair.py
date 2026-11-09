#!/usr/bin/env python3
"""Power-cycle rig adapter for a PS3111 drive. It reports the drive mode after boot.

The mode comes from the model in a fresh IDENTIFY through SG_IO:
  normal     the disk mounts
  satafirm   dead FTL
  burner     SATABURN
  rom        PS3111
  ''         absent
  ?(model)   any other model, or one s11vuc.target() refuses
Env: S11_PORT (by-path link), S11_RIG_PORT, S11_OUTPUT (command journal), S11_MODELS (normal-mode models).
cycle() sends no power cut without CAP_SYS_RAWIO, read access to the node and an appendable journal.

API:
  from rig_corsair import RigC
  with RigC() as r:
      mode = r.cycle()                          # power cycle, returns the mode after boot
      mode = r.cycle_until("normal", tries=20)  # cycle until the mode appears, exits on ?(model) or ''

  python3-rawio -I rig_corsair.py test       # one real power cycle: a loaded burner and the VUC unlock are lost
"""
from __future__ import annotations

import errno
import os
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import config  # noqa: E402
import powercycle as pc  # noqa: E402
import s11vuc as v  # noqa: E402

log = config.get_logger("rig")

# The link comes up 1-2 s after power-on. An IDENTIFY sent before that fails and the retry gets through.
# TODO: time a model change on the rig. PS3111 -> SATAFIRM takes 7-13 s, so 10 s can miss it.
MODE_WAIT_S = 10
MODE_RETRY_S = 0.02  # pause after a failed IDENTIFY, so instant failures cannot flood the journal
MODE_POLL_S = 0.2  # after an empty model, a missing node or an SG_IO error
CAP_SYS_RAWIO = 17  # CapEff bit, SG_IO needs it for ATA PASS-THROUGH
ACCESS_HINT = "the mode read needs an IDENTIFY through SG_IO, run under sudo python3-rawio -I"

# Models the drive reports in each mode. S11_MODELS adds the brand-specific normal-mode models.
MODELS = {"SATAFIRM   S11": "satafirm", "SATAFIRM S11": "satafirm",
          "SATABURN   SB": "burner", "SATABURN SB": "burner", "PS3111": "rom"}
# Every prefix of a mode model. Such a prefix in S11_MODELS is an abbreviation. It is never a normal-mode model.
MODEL_BEGINNINGS = tuple(k[:n] for k in MODELS for n in range(1, len(k) + 1))


def _bypath() -> str:
    """By-path link name of S11_PORT. sdX names change across power cycles."""
    port = config.device_port()
    if os.path.dirname(port) != pc.BY_PATH_DIR:
        raise config.ConfigError(f"S11_PORT={port}: the rig tools need a {pc.BY_PATH_DIR}/<port> link")
    return os.path.basename(port)


def normal_models() -> tuple[str, ...]:
    """mode_now() maps these S11_MODELS entries to 'normal'.

    Prefixes of mode models and entries with a mode name in them are dropped. No SATAFIRM variant then passes the normal-mode gates.
    """
    return tuple(
        m
        for m in config.accepted_models()
        if not config.model_matches(m, MODEL_BEGINNINGS)
        and not any(name in m for name in ("PS3111", "SATAFIRM", "SATABURN"))
    )


def warn_short_models() -> None:
    """Warn about normal-mode entries shorter than the 16 characters sysfs keeps.

    Such an entry matches only the whole model. An abbreviation makes require_known() stop the loop.
    """
    for m in normal_models():
        if len(m) < 16:
            log.warning("S11_MODELS entry %r has under 16 characters, so it gives mode normal only if it is the whole model", m)


def mode_of(model: str) -> str:
    """Mode of a drive model, '?(model)' for an unknown one."""
    for name, mode in MODELS.items():
        if config.model_matches(model, (name,)):
            return mode
    if config.model_matches(model, normal_models()):
        return "normal"
    return f"?({model})"


def require_normal(model: str) -> None:
    """Exit unless the IDENTIFY model is a normal-mode one. The DLMC header is known only in normal mode.

    For a ROM, SATAFIRM or burner model the refusal names the unlock path.
    """
    mode = mode_of(model)
    if mode in MODELS.values():
        raise SystemExit(f"drive reports {model!r} ({mode} mode): DLMC needs normal mode, which S11_MODELS cannot give here. "
                         "ftl_access.py runs once `s11vuc.py unlock` reports vuc_mode 3, after `s11vuc.py load-burner` from ROM, "
                         "capture_re.py and collect_l2p.py run only in normal mode.")
    if mode != "normal":
        raise SystemExit(f"drive reports {model!r}: normal mode needed, its model must be listed in S11_MODELS")


def require_known(mode: str) -> None:
    """Exit at a '?(model)' or '' mode. A cycle loop then stops at the first such read.

    More cycles cannot fix a foreign disk or a bad S11_MODELS entry. They would only cut power to a possibly healthy drive.
    The drive is left powered and sysfs untouched for the operator.
    """
    if mode.startswith("?("):
        raise SystemExit(f"drive reports {mode[2:-1]!r}, which is no known mode, so the cycles stop here. "
                         "Check S11_PORT, and list a normal-mode model in S11_MODELS in full or by its 16 sysfs characters.")
    if not mode:
        raise SystemExit(f"no IDENTIFY gave a model within {MODE_WAIT_S} s after the power came back, so the cycles stop here "
                         "and the drive stays powered. Read the IDENTIFY lines in the command journal and the kernel journal "
                         "before any further cycle.")


def require_access() -> str:
    """Command journal path. Exits without CAP_SYS_RAWIO, node read access or an appendable journal.

    A missing node or a creatable S11_OUTPUT passes.
    """
    with open("/proc/self/status") as status:
        caps = int(next(line for line in status if line.startswith("CapEff:")).split()[1], 16)
    if not caps >> CAP_SYS_RAWIO & 1:
        raise SystemExit(f"no CAP_SYS_RAWIO, so no power cut was sent: {ACCESS_HINT}")
    dev = os.path.realpath(config.device_port())
    if os.path.exists(dev) and not os.access(dev, os.R_OK):
        raise SystemExit(f"no read access to {dev}, so no power cut was sent: {ACCESS_HINT}")
    try:
        journal = config.command_journal()  # the journal s11vuc.Drive writes
        open(journal, "a").close()
    except OSError as e:
        raise SystemExit(f"command journal: {e}, so no power cut was sent: S11_OUTPUT must be writable by this user") from e
    return journal


def mode_now(timeout: float = MODE_WAIT_S) -> str:
    """Mode from a fresh IDENTIFY of the target drive, '' if no model comes within timeout seconds.

    sysfs lags behind mode changes and serves only as the model gate. A model it refuses gives '?(model)'.
    Failures are retried until the deadline. EPERM on SG_IO exits at once.
    EACCES on the node, as before udev is done, exits at the deadline.
    """
    _bypath()
    deadline = time.monotonic() + timeout
    while True:
        wait, denied = MODE_POLL_S, None
        try:
            with v.Drive() as d:
                model = v.identity(d.identify())[0].strip("\0 ")  # ata_string() keeps NULs, a zero reply is all NUL
            if model:
                return mode_of(model)
            log.info("mode read: IDENTIFY gave an empty model")
        except v.SafetyViolation as e:
            if getattr(e, "model", ""):
                return f"?({e.model})"
            log.info("mode read: %s", e)
        except v.VucError as e:
            log.info("mode read: %s", e)
            wait = MODE_RETRY_S
        except PermissionError as e:  # EACCES on the node or EPERM on SG_IO without CAP_SYS_RAWIO
            if e.errno != errno.EACCES:
                raise SystemExit(f"mode read: {e}: {ACCESS_HINT}") from e
            log.info("mode read: %s", e)
            denied = e
        except (v.sgio.SgioError, OSError) as e:  # node or sysfs entry missing during re-enumeration
            log.info("mode read: %s", e)
        if time.monotonic() + wait >= deadline:
            if denied:
                raise SystemExit(f"mode read: {denied}: {ACCESS_HINT}") from denied
            return ""
        time.sleep(wait)


class RigC:
    def __init__(self) -> None:
        rig_port = config.rig_port()
        if not os.path.exists(rig_port):
            sys.exit(f"rig serial port {rig_port} not found, connect the rig (set S11_RIG_PORT)")
        self.rig = pc.Rig(rig_port)
        self.port = pc.SataPort(_bypath())

    def __enter__(self) -> RigC:
        return self

    def __exit__(self, *a: object) -> None:
        try:
            self.rig.close()
        except Exception:
            pass

    def cycle(self, off_ms: int = 1500) -> str:
        """Power cycle the drive and return the mode after boot.

        A CYCLE line in s11vuc.Drive._journal_line format is fsync-ed to the journal first. The cut is then on record if the host dies.
        """
        config.journal_append(
            require_access(),
            os.path.realpath(config.device_port()),
            "rig",
            f"CYCLE {off_ms}",
        )
        self.rig.command("CYCLE %d" % off_ms)
        return mode_now()

    def cycle_until(self, want: str, tries: int = 20, off_ms: int = 1500) -> str:
        if want == "normal":
            if not normal_models():
                raise config.ConfigError("mode 'normal' needs the model the drive reports in that mode (set S11_MODELS)")
            warn_short_models()
        mode = ""
        for i in range(tries):
            mode = self.cycle(off_ms)
            log.info("cycle %d/%d: %s", i + 1, tries, mode)
            if mode == want:
                return mode
            require_known(mode)
        return mode


def main() -> None:
    if sys.argv[1:] not in ([], ["test"]):
        sys.exit(__doc__)
    with RigC() as r:
        print("state:", r.rig.command("STATE"))
        print("mode now:", mode_now(timeout=3))
        if sys.argv[1:] == ["test"]:
            print("test cycle:", r.cycle())


if __name__ == "__main__":
    main()

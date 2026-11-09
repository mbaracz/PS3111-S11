#!/usr/bin/env python3
from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "common"))
import config  # noqa: E402
import rig_corsair  # noqa: E402


def selftest() -> None:
    saved = os.environ.get("S11_MODELS")
    try:
        os.environ.pop("S11_MODELS", None)
        assert not rig_corsair.normal_models()
        assert (
            rig_corsair.mode_of("SATAFIRM   S11"),
            rig_corsair.mode_of("SATABURN SB"),
            rig_corsair.mode_of("PS3111"),
        ) == ("satafirm", "burner", "rom")
        for other in ("X SATAFIRM S11", "SATAFIRM S11 extra", "SATABURN SB 1", "PS3111 extra"):
            assert rig_corsair.mode_of(other) == f"?({other})", other
        for bad, unlock in (("SATAFIRM   S11", True), ("SATABURN SB", True), ("PS3111", True), ("Any Brand", False)):
            try:
                rig_corsair.require_normal(bad)
            except SystemExit as e:
                # a known mode names the unlock path, an unknown model names S11_MODELS
                assert ("s11vuc.py unlock" in str(e)) == ("s11vuc.py load-burner" in str(e)) == unlock, e
                assert ("must be listed" in str(e)) != unlock, e
                continue
            raise AssertionError(f"{bad} accepted")
        os.environ["S11_MODELS"] = "Any Brand,SATAFIRM"
        rig_corsair.require_normal("Any Brand")
        assert rig_corsair.mode_of("SATAFIRM   S11") == "satafirm"
        os.environ["S11_MODELS"] = "SATAFIRM  S11,SATABURN  SB"
        assert not rig_corsair.normal_models()  # respacing a mode model must not make it normal-mode
        os.environ["S11_MODELS"] = "PS3111,PS3111 X"
        assert not rig_corsair.normal_models() and rig_corsair.mode_of("PS3111") == "rom"
        variants = ("SATAFIRM   S11 X", "X SATAFIRM S11", "SATABURN   SB1", "X SATABURN SB")
        os.environ["S11_MODELS"] = ",".join(variants)
        assert not rig_corsair.normal_models()
        for variant in variants:
            try:
                rig_corsair.require_normal(variant)
            except SystemExit:
                continue
            raise AssertionError(f"{variant} accepted")
        os.environ["S11_MODELS"] = "SATAFIRM,SATABURN,SATAFIRM  S,SATABURN   S,SATA,S,PS,PS311"
        assert not rig_corsair.normal_models() and rig_corsair.mode_of("SATAFIRM") == "?(SATAFIRM)"
        os.environ["S11_MODELS"] = "SATA SSD,Any Brand,SATAFIRM"
        assert rig_corsair.normal_models() == ("SATA SSD", "Any Brand")  # sharing leading letters with a mode model is fine
        os.environ["S11_MODELS"] = "S,ST,PS,Any"
        for short in ("ST4000VN006-3CW1", "PS3111", "Any Brand"):
            assert rig_corsair.mode_of(short) != "normal", short
        assert not config.model_accepted("ST4000VN006-3CW1")
        for model in ("PS3111", "SATABURN   SB", "SATAFIRM   S11"):
            assert config.model_accepted(model), model
        # A long entry matches both the 40-character IDENTIFY model and the 16 characters sysfs keeps.
        os.environ["S11_MODELS"] = "Any Brand  Model 120GB SSD"
        full, sysfs = "Any Brand  Model 120GB SSD", "Any Brand  Model"
        assert (
            config.model_accepted(sysfs)
            and rig_corsair.mode_of(sysfs) == rig_corsair.mode_of(full) == "normal"
        )
        assert rig_corsair.mode_of("Any Brand Model") == "normal"  # runs of spaces collapse on both sides
        assert rig_corsair.mode_of("Any Brand  Mode") != "normal"
    finally:
        os.environ.pop("S11_MODELS", None)
        if saved is not None:
            os.environ["S11_MODELS"] = saved
    print("selftest OK")


if __name__ == "__main__":
    selftest()

# Safety

Most tools only read.
`Drive.vuc()` in `s11vuc.py` admits only reads and writes to controller RAM or state, and denies NAND write, erase and flashing.
The tools on this page go further.

## NAND write

[`s11reflash.py`](reflash.md) writes NAND and is destructive.
It runs only when the serial, the mode and the image SHA-256 match, the image passes validation and `--confirm` is given.

- No reflash without a reference image of the drive data. `s11reflash.py` does not check this, and the ~71% raw-scan image does not meet it.
- After a reflash the drive stays powered. Its commit point is unmeasured, so the cold cycle stays with the operator ([reflash](reflash.md)).

## Power cuts

`cycle.py`, `powercycle.py`, `rig_corsair.py test` and [`ftl_checkpoint_diag.py`](l2p-tools.md) cut the drive's power, which wipes a loaded burner and the VUC unlock.
`ftl_checkpoint_diag.py` does a cold boot at the start and after each hang, and sends `PWR OFF` at the end.

All of them take `S11_PORT` only as a by-path link.
`cycle.py`, `rig_corsair.py` and `ftl_checkpoint_diag.py` exit before the first cut without CAP_SYS_RAWIO, node access or a writable journal, and they journal each `CYCLE`.
The final `PWR OFF` of `ftl_checkpoint_diag.py` and the cuts of `powercycle.py` are not journaled, and only `powercycle.py` refuses on the model before the cut.

- An unknown model, or none within 10 s of power-on, ends a `cycle.py --target satafirm` or `--target normal` run with the drive powered.
  Read the IDENTIFY lines in the [command journal](setup.md#command-journal) (`vuc-commands-*.log` in `S11_OUTPUT`, default `./ps3111-output`, root-owned when a `sudo` run creates it) and the kernel journal before any further cycle: more cycles only cut a possibly healthy drive.
- Power cuts take no lock on the drive node, so a rig tool started in a second terminal can cut a running scan or reflash.

## Normal mode and DOWNLOAD MICROCODE

In normal mode the vendor firmware runs and can change NAND.
`cycle.py --target normal` starts it on purpose, and [`l2p_normal.py`, `capture_re.py`, `collect_l2p.py` and `ftl_access.py`](l2p-tools.md) work in it or send DOWNLOAD MICROCODE.
For these tools the normal-mode model must be in `S11_MODELS`.
Any other power-on may also come up in normal mode, and a plain power-on has no such check.

A drive that reports normal mode mounts and is outside the flow: take a `dd` image.

## Outputs and read-retry

Raw pages can hold personal data, so point `S11_OUTPUT` at a directory of your own.

Blind read-retry is not offered, because it was tried to exhaustion and destabilizes the controller ([why](recovery-flow.md#why-there-is-no-read-retry)).

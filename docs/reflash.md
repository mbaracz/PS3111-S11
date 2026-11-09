# Reflash: NAND write, last resort

The reflash is outside the [recovery flow](recovery-flow.md).

`s11reflash.py` writes firmware to NAND via DOWNLOAD MICROCODE, and the write is destructive.
It runs only when the serial, the mode and the image SHA-256 match, the image passes validation and `--confirm` is given.
The validation parses the image with `s11fw.py`, refuses the FORCE install type and allows only NORMAL in SATAFIRM mode.

The precondition is a reference image of the drive data.
`s11reflash.py` does not check it and never reads `S11_REFERENCE`, so the operator checks it before passing `--confirm`.
A ~71% image from the raw scan does not meet it: without a reference there is no reflash.

`s11reflash.py` sends IDENTIFY 2, 10, 30 and 60 s after the last segment and leaves the drive powered, because the commit point of the image is unmeasured and the cold cycle therefore stays with the operator.
After reading the IDENTIFY series the operator does the cold cycle with `cycle.py --target any --off-ms 3000`.
That is the only power cut allowed after a reflash; `cycle.py --target satafirm` or `--target normal` and `cycle_until()` must not be used.
No lock keeps a rig tool in a second terminal from cutting the power during the write, so run no rig tool meanwhile.

A failed segment gets the same IDENTIFY series before its error is raised.
Each IDENTIFY label holds the measured interval since the last sent segment, and the `REPLY` line of each segment in the journal holds its ATA registers, the count included.

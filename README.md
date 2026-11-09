# PS3111-S11

Tools for recovering data from a Phison PS3111-S11 SSD stuck in the "SATAFIRM S11" failure state, developed on a
Corsair Force LE200.

They talk to the drive over SG_IO (ATA, Phison vendor commands, DOWNLOAD MICROCODE), load the vendor burner into drive
RAM and read the NAND raw through it, while a Raspberry Pi Pico rig does the power cycles.
On the LE200 this recovered about 71% of the data, which is the ceiling of this read path.
Going higher takes the real L2P table or a firmware revive; the tools for both are in the repo, but they sit outside
the recovery flow.

A write-up of the method is in progress.

## Safety

Most tools only read: `Drive.vuc()` in `s11vuc.py` passes reads and writes to controller RAM or state, and denies NAND
write, erase and flashing.
Three groups of tools go further, and [safety](docs/safety.md) lists them with their guards.

- `s11reflash.py` writes NAND and is destructive. Never run it without a reference image of the drive data: the tool
  does not check for one, and the ~71% raw-scan image does not count.
- The rig tools cut the drive's power, which wipes a loaded burner and the VUC unlock. Nothing locks the drive node, so
  a rig tool started in a second terminal can cut a running scan or reflash.
- Any power-on may come up in normal mode, where the vendor firmware runs and can change NAND. A drive that reports
  normal mode mounts, so take a `dd` image and stop there.

Raw pages can hold personal data, so point `S11_OUTPUT` at a directory of your own.

## Quick start

You need Linux, Python 3.11+ and `python3-rawio`, a Python binary with `CAP_SYS_RAWIO`.
The rig, most L2P tools and the reflash also need pyserial, installed system-wide because the tools run with `-I`.
The rig itself is a Raspberry Pi Pico with [Powah](https://github.com/mbaracz/Powah) firmware, and the full list of
requirements is in [setup](docs/setup.md).

Every path and device comes from an environment variable, listed in [configuration](docs/setup.md#configuration):

- Give `S11_PORT` as the /dev/disk/by-path link, because the sdX name can change after a power cycle.
- Without the optional udev group, run the drive tools as `sudo S11_PORT=... python3-rawio ...`, with the variables
  after `sudo`. `powercycle.py` and any tool that may meet the drive in normal mode (`cycle.py`, `rig_corsair.py`, the
  normal-mode L2P tools) need `sudo` even with the group.
- The capacity defaults fit the 120 GB LE200. For another capacity pass `S11_TOTAL_SECTORS`, or the scans drop the
  frames beyond it without a warning.

Start by reading the live mode, which sends no power command:

```sh
sudo S11_PORT=/dev/disk/by-path/<port> python3-rawio -I recovery/common/s11vuc.py identify
```

| model            | mode       | next step                                                                    |
|------------------|------------|------------------------------------------------------------------------------|
| no answer        | `''`       | power on with `cycle.py`; if still absent, run the Powah bring-up tests      |
| `SATAFIRM   S11` | `satafirm` | close the jumper and cold start with `cycle.py`, up to 10 times              |
| `PS3111`         | `rom`      | load the burner                                                              |
| `SATABURN   SB`  | `burner`   | unlock VUC, then build both images                                           |
| the brand model  | `normal`   | outside the flow: the disk mounts, take a `dd` image                         |

`identify` accepts a brand model only as an `S11_MODELS` entry; otherwise it refuses the drive and names the model.
It checks the model sysfs shows, which can lag a power cycle.

The steps the table names are below, in flow order.
Run only the lines for the mode `identify` reports: `cycle.py` cuts the power and wipes a loaded burner and the
unlock, so after a scan exits with rc=3 re-run only the scan.

```sh
sudo S11_PORT=/dev/disk/by-path/<port> python3-rawio -I recovery/rig/cycle.py
sudo S11_PORT=/dev/disk/by-path/<port> S11_FIRMWARE=/path/to/firmware.BIN python3-rawio -I recovery/common/s11vuc.py load-burner
sudo S11_PORT=/dev/disk/by-path/<port> S11_VUC_KEYS=/path/to/vuc-keys python3-rawio -I recovery/common/s11vuc.py unlock
sudo S11_PORT=/dev/disk/by-path/<port> S11_VUC_KEYS=/path/to/vuc-keys python3-rawio -I recovery/raw-scan/build_u24.py
sudo S11_PORT=/dev/disk/by-path/<port> S11_VUC_KEYS=/path/to/vuc-keys python3-rawio -I recovery/raw-scan/recover.py
```

A scan stopped by a hang or a signal logs how to resume; the exit codes and the validation of both images are
in [raw-scan](docs/recovery-flow.md#2-raw-scan-raw-read-through-the-burner-ceiling-71).
The offline tests and the lint need no device: `python3 tests/run.py`, `ruff check`.

## Layout

| directory            | contents                                                              | touches the drive   |
|----------------------|-----------------------------------------------------------------------|---------------------|
| `recovery/common/`   | VUC and SG_IO transport, firmware format, ROM-mode reads, config      | yes, read-only      |
| `recovery/rig/`      | host side of the power-cycle rig and mode detection                   | yes                 |
| `recovery/raw-scan/` | the main method: raw READ_FLASH scan and the version arbiters         | yes, read-only NAND |
| `recovery/l2p/`      | reading the L2P table and the FTL-meta blocks                         | yes                 |
| `recovery/reflash/`  | firmware reflash via DOWNLOAD MICROCODE                               | yes, writes NAND    |
| `analysis/`          | offline work on dumps: comparison, L2P decode, file carving, Ghidra   | no                  |
| `docs/`              | the pages below                                                       | no                  |

## Documentation

| page                                   | contents                                                                        |
|----------------------------------------|---------------------------------------------------------------------------------|
| [safety](docs/safety.md)               | which tools write, cut power or start normal mode, and what guards them         |
| [setup](docs/setup.md)                 | requirements, every `S11_*` variable, `sudo` and the udev group, offline tests  |
| [recovery flow](docs/recovery-flow.md) | drive modes, entry, the raw scan, validation, exit codes, why no read-retry     |
| [L2P tools](docs/l2p-tools.md)         | outside the flow: the L2P and FTL-meta tools and the FTL-meta gate of a reflash |
| [reflash](docs/reflash.md)             | outside the flow, last resort: the NAND write, its guards and precondition      |

## License

Released under Creative Commons Attribution-NonCommercial-ShareAlike 4.0 International (CC BY-NC-SA 4.0).
See [`LICENSE`](LICENSE).

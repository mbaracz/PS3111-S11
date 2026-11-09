# Setup

Requirements and configuration of the PS3111-S11 recovery tools; read the [safety rules](safety.md) before a first run.

## Requirements

| requirement     | needed by                                                                                                                                                                       |
|-----------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Python 3.11+    | every Python tool, beyond the standard library only the entries below                                                                                                           |
| `python3-rawio` | tools that send ATA commands to the drive (a Python binary with `CAP_SYS_RAWIO`)                                                                                                |
| pyserial        | host tools in `recovery/rig/`, and through `rig_corsair.py` also `capture_re.py`, `collect_l2p.py`, `ftl_access.py`, `ftl_checkpoint_diag.py`, `l2p_normal.py`, `s11reflash.py` |
| numpy           | `analysis/raw-scan/cand3_analyze.py`, `analysis/raw-scan/prep_gate.py`                                                                                                          |
| `hdparm`        | `powercycle.py identify`                                                                                                                                                        |
| Ghidra          | `analysis/firmware/decomp.sh`                                                                                                                                                   |
| mypy 2.4.1      | the type check in `tests/run.py`, optional, in `.venv` or the running interpreter                                                                                               |
| Powah firmware  | the rig's Raspberry Pi Pico, from github.com/mbaracz/Powah (MicroPython 1.20+)                                                                                                  |

The tools run with `-I`, which leaves the user site-packages out of the path, so install pyserial and numpy system-wide.

`decomp.sh` runs only `DumpXtensa.java`, which also runs by hand, here on an image with load base `0x60000400`.
Its arguments are the output path and the load base: it creates the entry function at the load base, runs the analysis and writes the decompilation of the functions found:

```sh
"$GHIDRA_HEADLESS" "$(mktemp -d)" image -import image.bin -processor Xtensa:LE:32:default -loader BinaryLoader \
  -loader-baseAddr 0x60000400 -scriptPath analysis/firmware/ghidra \
  -postScript DumpXtensa.java image.c 0x60000400 -deleteProject
```

`ListFuncs.java` is an optional step that prints the function count and the memory size.
It hardcodes the load base `0x60000400` and runs as `-postScript ListFuncs.java` before `DumpXtensa.java`.

## Configuration

Every path and device comes from an environment variable, and no operator path is hardcoded.
A tool fails with a clear message when a value it needs is not set.

| variable              | meaning                                                                     | default                        |
|-----------------------|-----------------------------------------------------------------------------|--------------------------------|
| `S11_PORT`            | device node or /dev/disk/by-path link of the target drive                   | required for I/O               |
| `S11_OUTPUT`          | directory for dumps, logs and the command journal                           | `./ps3111-output`              |
| `S11_REFERENCE`       | image of the drive data used as ground truth (validation, analysis, l2p)    | required by those              |
| `S11_FIRMWARE`        | firmware .BIN image (load-burner, reflash)                                  | required by those              |
| `S11_VUC_KEYS`        | directory with the `vuc_key<N>.bin` unlock keys                             | required by unlock             |
| `S11_XOR0561`         | 16 KiB XOR-0561 scrambler stream                                            | required by FTL-meta, reflash  |
| `S11_FTL_BLOCKS`      | FTL-meta block map from `capture_re.py`, unread list is read beside it      | `<S11_OUTPUT>/ftl-blocks.json` |
| `S11_SUPERBLOCK`      | superblock for physical-logical inversion, path to a JSON `[ce, blk]` list  | built-in LE200 example         |
| `S11_FTL_TEST`        | FTL-meta blocks to test (`ftl_access.py`), path to a JSON `[ce, blk]` list  | built-in LE200 example         |
| `S11_RIG_PORT`        | serial port of the power-cycle rig                                          | `/dev/ttyACM0`                 |
| `S11_MODELS`          | extra accepted drive models, comma separated (`--target normal` needs one)  | controller defaults only       |
| `S11_TOTAL_SECTORS`   | user LBA count of the target drive                                          | `234441648` (120 GB LE200)     |
| `S11_PHYS_FRAMES`     | limit of the physical frame index in an L2P entry (FTL-meta and L2P tools)  | `50331648` (120 GB LE200)      |
| `S11_NTFS_PART_LBA`   | first sector of the NTFS partition in the image (`extract_files.py`)        | `2048`                         |
| `S11_NTFS_CLUSTER`    | sectors per cluster, for a lost boot sector (`extract_files.py`)            | from the boot sector           |
| `S11_NTFS_MFT_LCN`    | $MFT cluster, for a lost boot sector (`extract_files.py`)                   | from the boot sector           |
| `S11_EXPECT_SERIAL`   | serial number the drive must report for a reflash (or `--expect-serial`)    | required by reflash            |
| `S11_EXPECT_MODE`     | mode a reflash requires, `satafirm` or `normal` (or `--expect-mode`)        | required by reflash            |
| `S11_FIRMWARE_SHA256` | expected SHA-256 of the firmware image for a reflash (or `--sha256`)        | required by reflash            |
| `S11_CONFIRM`         | `1` confirms the NAND write of a reflash (or `--confirm`)                   | required by reflash            |
| `S11_FW_DIR`          | firmware-analysis directory: `fw712/*.bin` inputs, decompiled `*.c` outputs | required by `decomp.sh`        |
| `GHIDRA_HEADLESS`     | path to Ghidra's `support/analyzeHeadless`                                  | required by `decomp.sh`        |
| `S11_LOG_LEVEL`       | logging level (DEBUG, INFO, WARNING, ERROR)                                 | `INFO`                         |

### The drive port

The rig tools accept `S11_PORT` only as a /dev/disk/by-path link, because the sdX name can change after a power cycle.
`powercycle.py --by-path` takes the name of that same link.
The name must read `pci-<address>-ata-<port>`, where `<port>` can carry a `.<target>` suffix, and exactly one SCSI host must match the port.
Any other name, such as a USB link, stops `powercycle.py` and `RigC` with a ConfigError; `cycle.py` and `rig_corsair.py` use `RigC`, so they stop too.

### Drive models

`s11vuc.target()` refuses a drive unless its model is a known PS3111 identity, so a brand model has to be added through `S11_MODELS`.
`powercycle.py` refuses the same way, in `identify` before it runs `hdparm -I` and in a cycle before it detaches the drive, which means the normal-mode model must be in `S11_MODELS` there too.

An `S11_MODELS` entry is a whole model.
sysfs keeps only 16 characters of a model, so the comparison cuts both sides to 16 characters, collapses runs of spaces and tests for equality.

In normal mode the drive reports its brand model, and `cycle.py --target normal` waits for that model, so `S11_MODELS` must hold it.
An entry does not count as that model if it is a prefix of a mode model, such as `SATAFIRM`, `SATABURN`, `SATA` or `PS`, or if it contains `SATAFIRM`, `SATABURN` or `PS3111`.
With no other entry, `cycle.py --target normal` exits before the first cycle.
Any other entry under 16 characters stays valid but gets a warning before the first cycle, since it gives `normal` only if it is the whole model.

With `--target normal` or `--target satafirm`, a model outside the known modes ends the run with an error at its first read, because more cycles would only cut the power of a possibly healthy drive.
An empty mode, where IDENTIFY gives no model within 10 s after the power comes back, ends the run the same way.
The run then leaves the drive powered: read the IDENTIFY lines in the command journal and the kernel journal before any further cycle.

### Privileges

A tool needs `python3-rawio` when it sends ATA commands to the drive.
By default no file in `/etc` is assumed, so the drive node stays `root:disk` and the Pico port `root:dialout`, and opening them takes `sudo`.
Pass the variables after `sudo`, as in `sudo S11_PORT=... python3-rawio ...`; the outputs in `S11_OUTPUT` then belong to root.

Scripts under `recovery/<method>/` import the shared modules from `recovery/common/`.
Every script that imports repo modules sets `sys.dont_write_bytecode`, so no root-owned `__pycache__` lands in the repo.
`PYTHONDONTWRITEBYTECODE` cannot do this, because `-I` ignores it and `sudo` clears the environment.

`recovery/common/70-ps3111-access.rules` is an optional udev template for a drive group.
Its rules match only the ROM, burner and SATAFIRM models, so in normal mode, where the drive reports its brand model, the node stays `root:disk`.
A tool that may meet the drive in normal mode therefore still runs through `sudo` with the template installed, which covers the `cycle.py --target normal` lottery and a plain `cycle.py`.
The template also has a port-pinned line, which matches `ENV{ID_PATH}` together with the models; put it in place of the three model lines to keep any other disk out of the rule.

With the group created, the user in it and the rule loaded, tools run as `sg ps3111 -c "python3-rawio -I ..."` without a new login.
The rig tools also need the Pico port, which the Powah udev rule or the `dialout` group gives.
After a hang a re-enumeration creates a new node, and with the rule loaded that node opens for the group without a manual `chown`.
udev sets the group and mode a moment after devtmpfs creates the node, so after a re-enumeration `mode_now()` retries EACCES on the node for `rig_corsair.MODE_WAIT_S` seconds and then exits with the `sudo` hint.

### Command journal

A tool run without `sudo` writes its command journal to `S11_OUTPUT`, so the user must own that directory, while an `S11_OUTPUT` created by a `sudo` run belongs to root.
The journal is one file per day, so runs with and without `sudo` use separate `S11_OUTPUT` directories.

`cycle.py` and `rig_corsair.py` read the mode with an IDENTIFY through SG_IO and write that IDENTIFY to the journal.
They therefore run as `sudo python3-rawio -I` for the Pico port and the drive node; outside normal mode `sg ps3111` also works, with the template and Pico port access.
Before each power cut they write a `CYCLE` line to the journal and fsync it, and they exit before the first cut if `CAP_SYS_RAWIO`, read access to the drive node or write access to the journal is missing.
`powercycle.py` runs under `sudo` because it also writes to sysfs.

### The rig

The rig firmware, its build guide and the bring-up tests `test_led.py` and `test_rig.py` are in [Powah](https://github.com/mbaracz/Powah).
Its udev rule gives `/dev/pico-rig`, and `S11_RIG_PORT` can name it, but the tools here do not assume that rule or any other file in `/etc`.

### Examples

    S11_PORT=/dev/disk/by-path/<port> python3-rawio -I recovery/common/s11vuc.py identify
    S11_PORT=/dev/disk/by-path/<port> S11_VUC_KEYS=/path/to/vuc-keys recovery/raw-scan/run_cand3.sh

## Offline tests

`python3 tests/run.py` runs the offline tests, which need no device.
It runs every `test_*.py` in its own isolated process and exits non-zero on a failure; `python3 tests/run.py ftl` runs only paths that contain `ftl`.
The tests sit next to the module they test and in `tests/`.

`ruff check` lints the repo, and `ruff.toml` limits it to pyflakes and syntax errors.
A full `tests/run.py` also runs mypy in strict mode with `mypy.ini`, through `.venv/bin/python` if it has mypy, else through the running interpreter; without mypy it reports the check as skipped.
To set it up: `python3 -m venv .venv && .venv/bin/pip install mypy==2.4.1`.

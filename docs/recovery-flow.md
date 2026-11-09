# Recovery flow

The drive mode and the measurements decide which script runs next.
The flow covers a failed drive, one that does not report normal mode.
A drive in normal mode mounts, so it is outside the flow: take a `dd` image.

The outputs of every script go to `S11_OUTPUT`.

| drive mode (`mode_now()`) | model from `s11vuc.py identify`  | meaning                                |
|---------------------------|----------------------------------|----------------------------------------|
| `normal`                  | the brand model, in `S11_MODELS` | normal mode, the disk mounts           |
| `satafirm`                | `SATAFIRM   S11`                 | SATAFIRM, dead FTL (the failure state) |
| `burner`                  | `SATABURN   SB`                  | SATABURN, loader in RAM, ready to read |
| `rom`                     | `PS3111`                         | ROM, the burner can be loaded          |
| `''`                      | no answer                        | absent / no response                   |

## 1. Entry: the mode the drive reports on the rig

```mermaid
flowchart TD
    S(["Connect the drive to the rig"]) --> DET["Read the live mode, no power cycle<br/>s11vuc.py identify"]
    DET --> Q{"Which mode<br/>does the drive report?"}
    Q -->|" '' (absent) "| D["Power on: rig/cycle.py<br/>still absent: Powah test_led.py, test_rig.py"]
    Q -->|" '' after the rig tests "| DS(["Stop: fix the rig, cabling or drive"])
    Q -->|" satafirm "| E["Enter ROM: close the jumper<br/>cold start: rig/cycle.py"]
    Q -->|" satafirm after 10 cold starts "| ES(["Stop: ROM not reached<br/>check the jumper"])
    Q -->|" rom "| B["Load the burner:<br/>s11vuc.py load-burner"]
    Q -->|" burner "| U["Unlock VUC:<br/>s11vuc.py unlock"]
    D --> DET
    E --> DET
    B --> U
    U --> F(["Ready → raw-scan (stage 2)"])
```

Powah can short J2 while the power comes up (`ROMBOOT`), but the tools here do not send it.
Entering ROM and loading the burner stay manual, with the jumper and `s11vuc.py load-burner`; the rig only power-cycles.

Two commands read the live mode without sending a power command: `s11vuc.py identify`, and `python3-rawio -I recovery/rig/rig_corsair.py`, which also shows the rig state.
Both ask the drive with IDENTIFY.
Do not read the mode from sysfs: it keeps the model of the last enumeration, stays `PS3111` after `load-burner`, and can keep the model from before a power cycle.
The rig tools use sysfs only for the model gate.

About `cycle.py`:

- A power cut wipes a loaded burner and the VUC unlock from RAM. The flow runs `cycle.py` only where a cold start is wanted.
- The rig comes up with the power off. Until `cycle.py` powers the drive on, the first read gets no answer.
- The drive starts answering 1 to 4 s after power-on, so give it a few seconds after a cold start.
- ROM entry is intermittent and `--target` has no ROM choice. Each attempt is one `cycle.py` run, and the limit of 10 in the diagram matches the default `--tries`.

`s11vuc.py load-burner` refuses a drive outside ROM mode, and `unlock` needs `S11_VUC_KEYS`.
The raw-scan tools repeat the unlock when `vuc_mode` is not 3.
`ftl_access.py` runs the unlock itself at `vuc_mode` 2 in SATAFIRM or the burner.

## 2. Raw-scan: raw read through the burner (ceiling ~71%)

```mermaid
flowchart TD
    G["In the burner, VUC unlocked by stage 1<br/>or by the scan itself (S11_VUC_KEYS)"] --> H["build_u24.py → recover-u24.img<br/>u24 arbiter (best without a power cycle)"]
    G --> H2["recover.py → recover-logical.img<br/>u16 arbiter (baseline)"]
    H --> V["Validate vs the reference<br/>u16 image only: recover.py validate<br/>both images: analysis/raw-scan/cmp_u16_u24.py"]
    H2 --> V
    V --> JT["Optional quick sample, no verdict:<br/>ceiling_test.py (SATAFIRM or burner)"]
    V --> J["Measure the ceiling:<br/>ceiling_full.py (full pass, burner)"]
    JT --> J
    J --> K{"ceiling vs u16<br/>in the ceiling_full.py report?"}
    K -->|" ceiling ≈ u16 (hard for this read path)<br/>holes = 0x78 pages "| L(["Result: the better validated image<br/>ceiling ~71% of this read path"])
    K -->|" ceiling >> u16 (soft) "| M["Better arbiter offline, no image:<br/>cand3_scan.py → analysis/raw-scan/cand3_analyze.py<br/>u16 / u24 / tuple"]
    M -->|" keep the better validated image "| L
```

The arbiter picks the frame from the block with the highest counter.
0x78 holes are pages rejected by LDPC.

### Running the scans

`build_u24.py` and `recover.py` stop unless the drive reports the burner.
They unlock VUC themselves when `vuc_mode` is not 3:

    S11_PORT=/dev/disk/by-path/<port> S11_VUC_KEYS=/path/to/vuc-keys python3-rawio -I recovery/raw-scan/build_u24.py
    S11_PORT=/dev/disk/by-path/<port> S11_VUC_KEYS=/path/to/vuc-keys python3-rawio -I recovery/raw-scan/recover.py

`S11_VUC_KEYS` is used only in `vuc_mode` 2; `vuc_mode` 1 stops the scan before the first read.

Each scan writes an image, a best-key table and a state.
A start stops when only some of the three exist, when the table has another size, when the image is cut or when the state is unreadable.
For a new scan, move all three away.

A finished pass with lost pages returns rc=4 and gives no image path.
The state keeps the sum of lost pages, and a resumed pass ends the same way.

Both scans close `S11_OUTPUT` to mode 700 and keep their outputs owner-only; on a resume they take the group and other rights off the image.
The owner bits are left alone, and a read-only image still stops a scan run without sudo.
A shared `S11_OUTPUT` stops the scan.
Shared means sticky, writable by others or a mount point: point `S11_OUTPUT` at a directory of your own.

### Validation

`recover.py validate` checks only `recover-logical.img`, and only its written frames.
For `recover-u24.img` use `analysis/raw-scan/cmp_u16_u24.py`.
It compares both images with the reference frame by frame and needs `recover-logical.img` as well.

### Measuring the ceiling

The verdict comes from `ceiling_full.py`, a full pass that stops unless the drive reports the burner.
`ceiling_test.py` is only a quick sample: its ceiling - u16 gap depends on the sampling and on the tie rule, which keeps the first copy read.
It is documented for SATAFIRM with the jumper open but checks no mode, so it also runs in the burner, and it unlocks VUC itself.

`hard` in the diagram means the ceiling of this read path, not a physical limit.
An undecodable page is invisible to the measurement.

### Comparing arbiters offline

`cand3_scan.py` builds no image.
It logs the copies from the pages it keeps, and `cand3_analyze.py` computes offline which arbiter wins.
Expect its u16 and u24 figures to differ from those of the two images, for two reasons.
The candidate set is not the one `recover.py` and `build_u24.py` use (the `cand3_scan.py` docstring lists the differences), and two full passes differ wherever one of them fails to decode a page.

No tool builds an image with a tuple arbiter.
This step only measures, and the better of the two validated images stays the result.

### Exit codes

The full scans `recover.py`, `build_u24.py`, `cand3_scan.py`, `candidate_scan.py` and `ceiling_full.py` all run the block loop of `recovery/raw-scan/blockscan.py`.
They share its handling of read errors, hangs, checkpoints and stop signals:

| exit | meaning |
|------|---------|
| rc=2 | transport hang or a reply without ATA registers: the blocks before it are saved, reload the burner and re-run |
| rc=3 | SIGTERM, SIGHUP or Ctrl-C (the scan finishes the block in progress and saves) or a block with no readable page: re-run to resume |
| rc=4 | finished with lost pages, kept across runs |

## Tools outside the recovery flow

The [L2P tools](l2p-tools.md) and the [reflash](reflash.md) stay in the repo, but they are no step of the flow above.

## Why there is no read-retry

Rescuing the 0x78 holes by blind read-retry (0xA9 / closed-loop Vref) has been tried to exhaustion.
The Vref levels shift, but without the parity matrix the LDPC decoder has nothing to work with, and the attempts also destabilize the controller.
The only ways above the ceiling are the real L2P or an FW revive, both outside the flow.

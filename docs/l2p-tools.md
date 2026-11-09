# L2P tools

These tools are outside the [recovery flow](recovery-flow.md), and most of them depend on normal mode.
`capture_re.py` runs only in normal mode, `l2p_normal.py` switches the drive to it, and `ftl_checkpoint_diag.py` and `capture_ftl_pslc.py` need `sram-wide.bin` and `ftl-blocks.json` from `capture_re.py`.

## `ftl_checkpoint_diag.py`

### Reading the report

`ftl_checkpoint_diag.py` reads every FTL-meta block and reports whether an L2P copy is readable or 0x78 / erased.
A copy is readable when the report line `e8ffff1f blocks with readable content` is above 0.
The 9283b669 blocks hold content on pages such as 512 and 1024 but are no L2P copies, which is why the line `all FTL-meta blocks with content` stays out of the gate.

The blocks 0x78 and erased lines count both kinds.
They do not prove erasure on their own: an ATA error hides a page, a `HANG` block gives no content, and a block keeps the verdict `0x78` when another of its pages has an ATA error.
Calling the copies gone therefore also needs `pages with an ATA read error: 0` and `blocks outside this read, page 0 unread in the capture_re.py scan (reflash needs 0): 0`.

On that second line a count above 0 or `unknown` leaves erasure unproven, because a block missing from the map was never read and a rerun of `ftl_checkpoint_diag.py` does not read it either.
The count takes in every scanned block with an ATA error on page 0, so a value above 0 does not prove a missed FTL-meta block, but erasure stays unproven all the same.
`unknown` means no `ftl-blocks-unread.json` lies beside the map.
That is the case after a scan that stopped early, before any page 0 error, and for any map older than that list, including one passed through `S11_FTL_BLOCKS`.
Only a `capture_re.py` scan that tried page 0 of every block can give 0, and that scan runs only in normal mode, so settling the count takes a new scan in a new `S11_OUTPUT` and that scan's map.

### Reruns

A rerun reads the blocks with no entry, a `HANG` entry or a partial page list, and skips the other blocks listed in `ftl-ckpt-diag.json`, `read-error` ones included.
A repeat therefore starts by moving that file out of `S11_OUTPUT`.
A repeat in a new `S11_OUTPUT` needs `sram-wide.bin` there, and `ftl-blocks.json` there or in `S11_FTL_BLOCKS`.

A map without an e8ffff1f block, one that is empty or holds 9283b669 blocks alone, stops `ftl_checkpoint_diag.py` before the first drive command.
That run gives no report, and the gate stays closed.
The report line `entries kept unread from the state file` counts the entries left unread by the run; a repeat shows 0 there.

### Options

With `--skip-hang` a rerun skips the blocks with a `HANG` entry too, so a block that hangs on every read costs no cold boot.
The report lists those blocks as `HANG`.

With `--ce N[,N...]` a run reads only the blocks on those CEs and leaves the entries of the other CEs as they were.
The option can repeat and combines with `--skip-hang`.
The report of such a run names the selected CEs in `CEs selected by --ce` and counts the still unread blocks of the other CEs in `blocks of the CEs outside --ce left unread`, which a full read leaves at 0.
A selected CE without a block in the map stops the run before the first drive command.

With `--skip-page N[,N...]` a run sends no read for those pSLC pages and marks them `skipped`; valid pages run from 1 to the pages per block minus 1.
This keeps the rest of a block readable when its last pages hang the drive, which on the target drive in SATAFIRM are p1534 and p1535 on CE1.
A skipped page counts as read for the rerun check.
The report counts the `skipped` pages of the state in `pages marked skipped in the state`, and a full read leaves that count at 0 as well.

### The journal of a repeat

Keep the `vuc-commands-*.log` journal of the repeat.
A `REPLY` line follows every read, every DOWNLOAD MICROCODE and every failed command, a read that ended in an ATA error included.
It gives the sense, the ATA registers, the nonzero byte count and a BLAKE2b hash of the buffer.
For a NAND page read the line also names the page as `ce=`, `ce_addr=`, `block=` and `page=`, so each line stands alone, even after a resume or with several tools in one daily journal.

When the transport of a command fails, on a timeout or a host_status, an `ERROR` line with the exception class and text takes the place of the `REPLY` line.
`rom.py` writes such an `ERROR` line to its `rom-commands-*.log` journal too.

If the repeat gives the same result, the blocks with an ATA error or a `HANG` stay open and do not count as erased.

## `ftl_access.py`

`ftl_access.py` is the decisive experiment.
If the FTL-meta blocks read raw (pSLC / without ECC), the real L2P becomes available and ~100% is in reach.
If not, the ceiling stays ~71%, and going higher needs an FW write.

It sends DLMC only in normal mode, and only with the normal-mode model in `S11_MODELS`.
In SATAFIRM or the burner at `vuc_mode` 2 it runs the unlock itself, without DLMC, with the key from `S11_VUC_KEYS`.

## Captures in normal mode

`capture_re.py` and `collect_l2p.py` run only in normal mode, so the normal-mode model must be in `S11_MODELS`.
`capture_re.py` also writes `ftl-blocks-unread.json` beside `ftl-blocks.json`.
That file holds `{"ce:blk": "error text"}` for each block with an ATA error on page 0, and a scan that hung after such an error keeps the list.

`l2p_normal.py` reads in normal mode, and from the burner or ROM it first starts the vendor firmware through the mode register.
That path stops before the mode register write unless `S11_MODELS` holds a normal-mode model entry of at least 16 characters, either the whole model or its 16 sysfs characters, because otherwise `target()` can refuse the way back to ROM.
Only the entries kept by `rig_corsair.normal_models()` count: a mode model, its beginning or a variant of it does not open that path.

## Outputs

`l2p_normal.py`, `capture_ftl_pslc.py` and `burner_l2p_test.py` stop before the first drive command when their outputs already exist in `S11_OUTPUT`, because a dump from normal mode cannot be repeated and vendor firmware can change NAND between runs.
For `l2p_normal.py` the outputs are the pages in `l2p-dump/`.

To repeat `capture_ftl_pslc.py` or `burner_l2p_test.py`, move the old outputs away or pick a new `S11_OUTPUT`.
The new `S11_OUTPUT` must hold `ftl-blocks.json`, or `S11_FTL_BLOCKS` must point to one, and for `capture_ftl_pslc.py` it must also hold `sram-wide.bin`.
Without these files both tools stop before they open the drive.

The raw pages can hold personal data, so `s11vuc.py`, `capture_re.py`, `collect_l2p.py`, `ftl_access.py`, `capture_ftl_pslc.py`, `burner_l2p_test.py` and `l2p_normal.py` close `S11_OUTPUT` to mode 700 and keep their outputs owner-only.
Like the image scans and `extract_files.py`, these tools stop on a shared `S11_OUTPUT` before the first drive command.
Shared means sticky, writable by others or a mount point, also behind a link.

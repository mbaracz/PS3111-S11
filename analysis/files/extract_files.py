#!/usr/bin/env python3
"""
extract_files.py: extract files from recover-u24.img without mounting it ($MFT rec0 is damaged).
Copies main $DATA only. Bytes past the initialized size become zeros, written as holes.
Skips directories and compressed files. MFT records are taken as 1024 B.

Input: <S11_OUTPUT>/recover-u24.img, partition at sector S11_NTFS_PART_LBA (default 2048).

S11_NTFS_CLUSTER (sectors per cluster) and S11_NTFS_MFT_LCN replace a lost boot sector.

Output: <S11_OUTPUT>/extracted-files, deleted files in extracted-files-deleted.

Torn, cut short, possibly stale or nameless files go to the -incomplete sibling of each.
A nameless file gets the name record-<n>.
Personal data: S11_OUTPUT and the output dirs get mode 700, files 600.
The run stops if S11_OUTPUT is shared: sticky, writable by others or a mount point.
Exit: 0 ok, 1 on a shared S11_OUTPUT, a nonempty output directory, a bad variable or geometry, a write, read or record error, or records left out by a cap.

    python3 -I analysis/files/extract_files.py
"""

from __future__ import annotations

import collections, os, struct, sys
from collections.abc import Iterator
from typing import BinaryIO, TypeAlias, cast
sys.dont_write_bytecode = True
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import config

S11OUT = config.output_path()
IMG = os.path.join(S11OUT, "recover-u24.img")
OUT = os.path.join(S11OUT, "extracted-files")
DELETED = OUT + "-deleted"  # a sibling so a live file of that name cannot clash
INCOMPLETE = "-incomplete"
PART: int
CLUS: int
MFT_OFF: int
PART = CLUS = MFT_OFF = None  # type: ignore[assignment]  # NTFS partition start, bytes per cluster and $MFT offset, set by geometry()
SCAN = 2 << 30  # bytes of MFT region scanned
REC = 1024
CH = 64 << 20  # bytes read from the image at a time
MAXF = 20000  # file count limit
MAXSZ = 50 << 30  # total size limit

FileKey: TypeAlias = tuple[int, int]
Group: TypeAlias = list[tuple[bytes, bool]]
Extent: TypeAlias = tuple[int, bytes, int, int]
Piece: TypeAlias = tuple[int | None, int]


def env_number(name: str, default: int | None = None) -> int | None:
    """Parse a decimal environment variable, or return default when it is unset or empty. Exits on any other value."""
    value = os.environ.get(name)
    if not value:
        return default
    if not value.isdecimal():
        sys.exit(f"{name}={value}: expected a decimal number")
    return int(value)


def geometry(f: BinaryIO) -> None:
    """Set PART from S11_NTFS_PART_LBA, CLUS and MFT_OFF from the other variables. The boot sector fills in what those leave out."""
    global CLUS, MFT_OFF, PART
    PART = cast(int, env_number("S11_NTFS_PART_LBA", 2048)) * 512
    spc = env_number("S11_NTFS_CLUSTER")
    lcn = env_number("S11_NTFS_MFT_LCN")
    if spc is None or lcn is None:
        f.seek(PART)
        boot = f.read(512)
        if boot[3:11] != b"NTFS    " or boot[0x0B:0x0D] != b"\0\x02" or boot[510:] != b"\x55\xaa":
            sys.exit(f"no NTFS boot sector with 512 B sectors at byte {PART}: set S11_NTFS_PART_LBA, "
                     "or S11_NTFS_CLUSTER and S11_NTFS_MFT_LCN if it is lost")
        spc = boot[0x0D] if spc is None else spc
        lcn = struct.unpack_from("<Q", boot, 0x30)[0] if lcn is None else lcn
    CLUS = spc * 512
    MFT_OFF = PART + lcn * CLUS
    if not spc or spc & (spc - 1) or MFT_OFF >= f.seek(0, os.SEEK_END):
        sys.exit(f"bad NTFS geometry: {spc} sectors per cluster, $MFT at cluster {lcn}, partition at byte {PART}")


def fixup(rec: bytes) -> tuple[bytes, bool]:
    """Apply the update sequence and return (record, torn). A sector without the sequence number stays as read."""
    usa, cnt = struct.unpack_from("<HH", rec, 4)
    if cnt != len(rec) // 512 + 1 or usa + 2 * cnt > len(rec):
        return rec, True
    out = bytearray(rec)
    torn = False
    for i in range(1, cnt):
        end = i * 512
        if out[end - 2 : end] == rec[usa : usa + 2]:
            out[end - 2 : end] = rec[usa + 2 * i : usa + 2 * i + 2]
        else:
            torn = True
    return bytes(out), torn


def runs(data: bytes) -> list[tuple[int | None, int]]:
    """Decode NTFS data runs into a list of (lcn|None, cluster_count)."""
    out: list[tuple[int | None, int]] = []
    i = 0
    prev = 0
    while i < len(data) and data[i] != 0:
        h = data[i]
        i += 1
        ln, of = h & 0xF, h >> 4
        if ln == 0 or i + ln + of > len(data):
            break
        cnt = int.from_bytes(data[i : i + ln], "little")
        i += ln
        if of:
            off = int.from_bytes(data[i : i + of], "little", signed=True)
            i += of
            prev += off
            out.append((prev, cnt))
        else:
            out.append((None, cnt))  # sparse
    return out


def attrs(rec: bytes) -> Iterator[tuple[int, int, int]]:
    off = struct.unpack_from("<H", rec, 0x14)[0]
    while off + 8 <= len(rec):
        atype = struct.unpack_from("<I", rec, off)[0]
        if atype == 0xFFFFFFFF:
            break
        alen = struct.unpack_from("<I", rec, off + 4)[0]
        if alen == 0 or off + alen > len(rec):
            break
        yield atype, off, alen
        off += alen


def get_name(rec: bytes) -> str | None:
    best = None
    for atype, off, alen in attrs(rec):
        if atype != 0x30 or alen < 0x18:
            continue
        co = struct.unpack_from("<H", rec, off + 0x14)[0]
        c = off + co
        if c + 0x42 > len(rec):
            continue
        nlen = rec[c + 0x40]
        ns = rec[c + 0x41]
        try:
            nm = rec[c + 0x42 : c + 0x42 + nlen * 2].decode("utf-16-le", "replace")
        except Exception:
            nm = ""
        if nm and (best is None or ns in (1, 3)):  # prefer Win32/long
            best = nm
    return best


def records(f: BinaryIO) -> Iterator[tuple[bytes, bool]]:
    """Yield (record, torn) from fixup() for every FILE record in the MFT region."""
    pos = MFT_OFF
    end = MFT_OFF + SCAN
    while pos < end:
        f.seek(pos)
        buf = f.read(min(CH, end - pos))
        if not buf:
            break
        for o in range(0, len(buf) - REC + 1, REC):  # + 1 keeps the last slot
            if buf[o : o + 4] == b"FILE":
                yield fixup(buf[o : o + REC])
        pos += len(buf)


def file_key(rec: bytes) -> FileKey:
    """Return the (base record reference, in-use flag) key shared by all records of a file."""
    live = rec[0x16] & 0x01
    ref = struct.unpack_from("<Q", rec, 0x20)[0]
    if not ref:
        num = struct.unpack_from("<I", rec, 0x2C)[0]
        seq = struct.unpack_from("<H", rec, 0x10)[0]
        if not live:
            seq -= 1  # freeing a record raises its sequence number past the references to it
        ref = seq << 48 | num
    return ref, live


def extension_records(f: BinaryIO) -> tuple[dict[FileKey, Group], dict[FileKey, Group], int]:
    """Return (extension records by file key, the subset without a base record, record count)."""
    index: dict[FileKey, Group] = {}
    bases = set()
    total = 0
    for rec, torn in records(f):
        total += 1
        if struct.unpack_from("<Q", rec, 0x20)[0]:
            index.setdefault(file_key(rec), []).append((rec, torn))
        else:
            bases.add(file_key(rec))
    return index, {key: group for key, group in index.items() if key not in bases}, total


def data_extents(parts: list[bytes]) -> tuple[list[Extent], bool]:
    """Return the main $DATA extents as (vcn, record, offset, length) sorted by vcn, and whether a $DATA header is cut."""
    out = []
    cut = False
    for rec in parts:
        for atype, aoff, alen in attrs(rec):
            if atype != 0x80:
                continue
            if alen < 0x18 or rec[aoff + 8] and alen < 0x40:
                cut = True
            elif rec[aoff + 9] == 0:  # name_len==0 = main $DATA
                vcn = struct.unpack_from("<Q", rec, aoff + 0x10)[0] if rec[aoff + 8] else 0
                out.append((vcn, rec, aoff, alen))
    return sorted(out, key=lambda e: e[0]), cut


def extent_runs(rec: bytes, aoff: int, alen: int) -> list[tuple[int | None, int]]:
    """Decode the runs of a non-resident extent with runs()."""
    ro = struct.unpack_from("<H", rec, aoff + 0x20)[0]
    return runs(rec[aoff + ro : aoff + alen])


def extents_clash(extents: list[Extent]) -> bool:
    """Check whether two of the vcn-sorted extents hold the same VCN. A resident value holds every VCN."""
    end = 0
    for vcn, rec, aoff, alen in extents:
        if vcn < end:
            return True
        end = 1 << 64  # past any VCN, for a resident value
        if rec[aoff + 8]:
            end = vcn + max(1, sum(cnt for _, cnt in extent_runs(rec, aoff, alen)))
    return False


def empty_stream(extents: list[Extent]) -> bool:
    """Return whether the extents are a single main $DATA attribute at VCN 0 with a stream size of 0."""
    vcn, rec, aoff, _ = extents[0]
    fmt, off = ("<Q", 0x30) if rec[aoff + 8] else ("<I", 0x10)
    return len(extents) == 1 and not vcn and not struct.unpack_from(fmt, rec, aoff + off)[0]


def stream_pieces(f: BinaryIO, extents: list[Extent]) -> tuple[list[Piece], bool]:
    """Return the stream as (image offset, length) pieces, offset None for zeros, and whether they reach its size.
    Reads nothing. Every size comes from a possibly damaged record."""
    vcn, first, aoff, _ = extents[0]
    if vcn != 0:
        return [], False  # the stream size lives in the extent at VCN 0
    real, init = struct.unpack_from("<QQ", first, aoff + 0x30)
    image = f.seek(0, os.SEEK_END)
    init = min(init, real)  # a damaged record must not read past the stream
    rl = []
    next_vcn = 0
    for vcn, rec, aoff, alen in extents:
        if vcn != next_vcn or not rec[aoff + 8]:
            break  # bytes past a gap would land at the wrong file offset
        extent = extent_runs(rec, aoff, alen)
        rl += extent
        next_vcn += sum(cnt for _, cnt in extent)
    pieces: list[Piece] = []
    found = 0
    for lcn, cnt in rl:
        if found >= init:
            break
        n = min(cnt * CLUS, init - found)  # a wild run must not read past init
        if lcn is None:
            pieces.append((None, n))
        elif lcn < 0:
            break
        else:
            pos = min(PART + lcn * CLUS, image)
            pieces.append((pos, min(n, image - pos)))
        found += pieces[-1][1]
        if pieces[-1][1] < n:
            break  # bytes past the image end would land at the wrong file offset
    # init alone bounds a wild run. One stream must not use up the cap.
    # A real sparse file larger than the image, or as large as the cap, counts as damaged. Raise MAXSZ if one turns up.
    if init > image or sum(n for pos, n in pieces if pos is not None) >= MAXSZ:
        return [], False
    if found >= init and real <= image:  # a stream cut ahead of init keeps only the bytes found
        pieces.append((None, real - init))
        found = real
    return pieces, found >= real


def write_stream(f: BinaryIO, pieces: list[Piece], w: BinaryIO) -> int:
    """Write the pieces to w, zeros as holes, and return the bytes read. A failed or short read ends the file there."""
    copied = 0
    for pos, n in pieces:
        if pos is None:
            w.seek(n, os.SEEK_CUR)
            continue
        for start in range(pos, pos + n, CH):
            want = min(CH, pos + n - start)
            try:
                f.seek(start)
                chunk = f.read(want)
            except (OSError, MemoryError):
                return copied
            w.write(chunk)
            copied += len(chunk)
            if len(chunk) < want:
                return copied
    w.truncate()  # a hole at the end gets its length here
    return copied


def next_path(seen: dict[tuple[str, str], int], dest: str, safe: str) -> str:
    """Return a free path for safe in dest, numbered from the second use on."""
    seen[dest, safe] = seen.get((dest, safe), 0) + 1
    return os.path.join(dest, safe if seen[dest, safe] == 1 else f"{safe}~{seen[dest, safe]}")


class Runner:
    """One extraction run over the open image f and the counts for its report."""

    def __init__(self, f: BinaryIO) -> None:
        self.f = f
        self.ext, self.lost, self.total = extension_records(f)
        self.nfile = self.ndir = self.nextent = self.nres = self.nnon = self.nwrite = 0
        self.torn = self.failed = self.unread = self.nskip = self.raised = 0
        self.delfile = self.delres = self.delnon = self.delcomp = 0
        self.tot = 0
        self.comp = 0
        self.seen: dict[tuple[str, str], int] = {}
        self.count: collections.Counter[str] = collections.Counter()
        self.size: collections.Counter[str] = collections.Counter()
        self.stopped: list[str] = []  # caps hit while records remain

    def run(self) -> int:
        """Write the files of the FILE records until a cap is hit and return the exit code of report()."""
        for rec, is_torn in records(self.f):
            if self.nwrite >= MAXF:
                self.stopped.append(f"MAXF={MAXF} files")
            if self.tot >= MAXSZ:
                self.stopped.append(f"MAXSZ={MAXSZ} B")
            if self.stopped:
                break
            self.torn += is_torn
            key = file_key(rec)
            live = key[1]
            num = key[0] & ((1 << 48) - 1)
            try:
                found = self.collect_records(rec, key)
                if found is None:
                    continue
                file = self.classify(rec, is_torn, live, *found)
                if file is not None:
                    self.write_one(num, live, *file)
            except Exception as e:
                self.raised += 1
                # the exception text can quote the record
                print(f"record {num}: skipped: {type(e).__name__}", file=sys.stderr)
        return self.report()

    def collect_records(self, rec: bytes, key: FileKey) -> tuple[list[bytes], Group] | None:
        """Count rec and return (base, group) when its file is read now, else None."""
        flags = struct.unpack_from("<H", rec, 0x16)[0]
        if struct.unpack_from("<Q", rec, 0x20)[0]:
            self.nextent += 1
            if key not in self.lost:
                return None  # read with its base record, or with the first of its lost group
            return [], self.lost.pop(key)
        if flags & 0x02:
            self.ndir += 1
            return None
        self.nfile += 1
        self.delfile += not key[1]
        return [rec], self.ext.get(key, [])

    def classify(
        self,
        rec: bytes,
        is_torn: bool,
        live: int,
        base: list[bytes],
        group: Group,
    ) -> tuple[str | None, bytes, list[Piece], bool] | None:
        """Count the main $DATA of a file and return (name, content, pieces, whole), or None to leave the file out."""
        parts = base + [r for r, _ in group]
        rent = is_torn or any(is_rent for _, is_rent in group)
        name = next(filter(None, map(get_name, parts)), None)
        extended = group or any(atype == 0x20 for atype, _, _ in attrs(rec))
        extents, cut = data_extents(parts)
        pieces: list[Piece]
        content, pieces = b"", []
        if extents:
            _, first, aoff, _ = extents[0]
            aflags = struct.unpack_from("<H", first, aoff + 0x0C)[0]
            if aflags & 0x0001:
                self.comp += 1
                self.delcomp += not live
                return None  # compression is not supported
            if not (name or extended or cut or rent) and empty_stream(extents):
                self.nskip += 1
                return None
            if first[aoff + 8] == 0:
                sz = struct.unpack_from("<I", first, aoff + 0x10)[0]
                co = struct.unpack_from("<H", first, aoff + 0x14)[0]
                content = first[aoff + co : aoff + co + sz]
                whole = len(content) == sz
                self.nres += 1
                self.delres += not live
            else:
                self.nnon += 1
                self.delnon += not live
                pieces, whole = stream_pieces(self.f, extents)
        elif (
            base and extended
            or cut
            or rent
        ):
            whole = False  # no record found holds a readable $DATA
        else:
            self.nskip += 1
            return None
        if (
            not name
            or not base
            or rent
            or extents_clash(extents)
        ):
            whole = False
        return name, content, pieces, whole

    def write_one(
        self,
        num: int,
        live: int,
        name: str | None,
        content: bytes,
        pieces: list[Piece],
        whole: bool,
    ) -> None:
        """Write a file under a free name in its output directory and count it."""
        name = name or f"record-{num}"
        safe = "".join(c if c.isalnum() or c in " ._-()[]" else "_" for c in name)[:120]
        dest = OUT if live else DELETED
        if not whole:
            dest += INCOMPLETE
        path = next_path(self.seen, dest, safe)
        try:
            with open(path, "wb") as w:
                w.write(content)
                copied = write_stream(self.f, pieces, w)
            length = os.path.getsize(path)
            if copied < sum(n for pos, n in pieces if pos is not None):
                self.unread += 1
                print(f"record {num}: read failed", file=sys.stderr)
                if whole:
                    dest += INCOMPLETE
                    os.rename(path, next_path(self.seen, dest, safe))
        except OSError as e:
            # A partial file can stay behind: rerun in an empty directory after exit code 1.
            self.failed += 1
            # file names stay out of logs
            print(f"record {num}: write failed: {e.strerror}", file=sys.stderr)
            return
        self.nwrite += 1  # the MAXF and MAXSZ caps cover every directory
        self.tot += len(content) + copied  # zeros stay holes and take no disk
        self.count[dest] += 1
        self.size[dest] += length

    def report(self) -> int:
        """Print the counts and return the exit code."""
        print(
            f"FILE records: {self.nfile} files ({self.delfile} deleted) + {self.ndir} dirs + {self.nextent} extension records"
        )
        print(f"  torn (a sector without the update sequence number stays as read): {self.torn}")
        print(
            f"  $DATA resident: {self.nres} ({self.delres} deleted), non-resident: {self.nnon} ({self.delnon} deleted),"
            f" compression-skipped: {self.comp} ({self.delcomp} deleted)"
        )
        out_dirs = [
            ("in-use", OUT),
            ("deleted", DELETED),
            ("incomplete in-use", OUT + INCOMPLETE),
            ("incomplete deleted", DELETED + INCOMPLETE),
        ]
        for label, d in out_dirs:
            print(
                f"  written {label} files: {self.count[d]}  ({self.size[d] / 2**30:.2f} GiB, {self.size[d]} B) -> {d}"
            )
        print(f"  write errors: {self.failed}")
        print(f"  read errors, files cut short: {self.unread}")
        print(f"  records skipped, no main $DATA found: {self.nskip}")
        print(f"  records skipped by an exception: {self.raised}")
        if self.stopped:
            left = self.total - self.nfile - self.ndir - self.nextent  # each record read adds to exactly one of these
            print(f"  stopped by {' and '.join(self.stopped)}, FILE records left out of this report: {left}")
        return 1 if self.failed or self.unread or self.raised or self.stopped else 0


def main() -> int:
    dirs = (OUT, DELETED, OUT + INCOMPLETE, DELETED + INCOMPLETE)
    used = [d for d in dirs if os.path.isdir(d) and os.listdir(d)]
    if used:
        sys.exit(f"output directories not empty, move their files away: {', '.join(used)}")
    for d in dirs:
        config.private_dir(os.path.basename(d))  # each d sits right in S11_OUTPUT
    with open(IMG, "rb") as f:
        geometry(f)
        return Runner(f).run()


if __name__ == "__main__":
    if sys.argv[1:]:
        sys.exit(__doc__)
    sys.exit(main())

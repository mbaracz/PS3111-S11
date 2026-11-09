#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import io
import os
import struct
import sys
import tempfile
from typing import BinaryIO, NoReturn

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(
    0,
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "recovery", "common"),
)
import extract_files as ef  # noqa: E402


def synthetic_record(
    flags: int,
    name: str,
    data: bytes | None,
    extra: bytes | bytearray = b"",
    num: int = 0,
    seq: int = 1,
    base: int = 0,
) -> bytearray:
    """Build a FILE record with a valid update sequence, one $FILE_NAME, a resident $DATA unless data is None, and the extra attributes."""
    rec = bytearray(ef.REC)
    rec[:4] = b"FILE"
    struct.pack_into("<HH", rec, 4, 0x30, 3)
    struct.pack_into("<H", rec, 0x10, seq)
    struct.pack_into("<HH", rec, 0x14, 0x38, flags)
    struct.pack_into("<Q", rec, 0x20, base)
    struct.pack_into("<I", rec, 0x2C, num)
    rec[0x30:0x32] = rec[510:512] = rec[1022:1024] = b"\x01\x00"
    struct.pack_into("<IIIIIH", rec, 0x38, 0x30, 0x70, 0, 0, 0, 0x18)
    rec[0x90], rec[0x91] = len(name), 3
    rec[0x92 : 0x92 + 2 * len(name)] = name.encode("utf-16-le")
    end = 0xA8
    if data is not None:
        struct.pack_into("<IIIIIH", rec, end, 0x80, 0x40, 0, 0, len(data), 0x18)
        rec[end + 0x18 : end + 0x18 + len(data)] = data
        end += 0x40
    rec[end : end + len(extra)] = extra
    struct.pack_into("<I", rec, end + len(extra), 0xFFFFFFFF)
    return rec


def synthetic_extent(vcn: int, real: int, *lcns: int | None, init: int | None = None) -> bytearray:
    """Build a non-resident main $DATA with a one-cluster run per LCN, None for a sparse run.
    Run i keeps its count at 0x41 + 10*i. init defaults to real."""
    attr = bytearray(0x48 + 10 * len(lcns))
    struct.pack_into("<IIB", attr, 0, 0x80, len(attr), 1)
    struct.pack_into("<QQH", attr, 0x10, vcn, vcn, 0x40)
    struct.pack_into("<QQ", attr, 0x30, real, real if init is None else init)
    prev = 0
    for i, lcn in enumerate(lcns):
        if lcn is None:
            attr[0x40 + 10 * i : 0x4A + 10 * i] = b"\x09\x01" + bytes(8)
            continue
        delta = (lcn - prev).to_bytes(8, "little", signed=True)
        attr[0x40 + 10 * i : 0x4A + 10 * i] = b"\x81\x01" + delta
        prev = lcn
    return attr


def synthetic_cut(rec: bytearray) -> bytearray:
    """Put a $DATA attribute at the very end of rec. Its length stops the header at 8 bytes."""
    end = rec.index(b"\xff\xff\xff\xff")
    struct.pack_into("<II", rec, end, 0x70, 1016 - end)
    struct.pack_into("<IH", rec, 1016, 0x80, 8)  # offsets 1022-1023 hold the sequence number
    return rec


def synthetic_split(rec: bytearray) -> bytearray:
    """Put a resident $DATA in rec. Its type field ends the first sector."""
    end = rec.index(b"\xff\xff\xff\xff")
    struct.pack_into("<II", rec, end, 0x70, 508 - end)
    struct.pack_into("<IIIIIH", rec, 508, 0x80, 0x40, 0, 0, 4, 0x18)
    rec[532:536] = b"kept"
    struct.pack_into("<I", rec, 572, 0xFFFFFFFF)
    return rec


def synthetic_sealed(rec: bytearray) -> bytearray:
    """Seal rec as NTFS stores it. The sector ends move to the array and the sequence number takes their place."""
    rec[0x32:0x34], rec[510:512] = rec[510:512], rec[0x30:0x32]
    rec[0x34:0x36], rec[1022:1024] = rec[1022:1024], rec[0x30:0x32]
    return rec


def synthetic_torn(rec: bytearray, sector: int = 1) -> bytearray:
    """Tear a sector of rec by overwriting the sequence number at its end."""
    rec[sector * 512 - 2 : sector * 512] = b"\xee\xee"
    return rec


def synthetic_compressed(rec: bytearray) -> bytearray:
    """Set the compression flag on the resident $DATA of rec."""
    struct.pack_into("<H", rec, 0xA8 + 0x0C, 0x0001)
    return rec


def run_main(image: bytes | bytearray) -> tuple[int, dict[tuple[str, str], bytes], str]:
    """Run main() on a synthetic image and return its exit code, the files it wrote and its report."""
    with tempfile.TemporaryDirectory() as d:
        ef.IMG = os.path.join(d, "img")
        ef.OUT = os.path.join(d, "live")
        ef.DELETED = os.path.join(d, "deleted")
        os.environ.update(
            S11_OUTPUT=d,
            S11_NTFS_PART_LBA="0",
            S11_NTFS_CLUSTER=str(ef.CLUS // 512),
            S11_NTFS_MFT_LCN="0",
        )
        with open(ef.IMG, "wb") as w:
            w.write(image)
        os.umask(0o002)  # a permissive umask and an empty directory left by an earlier run
        os.mkdir(ef.OUT)
        report = io.StringIO()
        with contextlib.redirect_stdout(report), contextlib.redirect_stderr(report):
            code = ef.main()
        got = {}
        for top in (ef.OUT, ef.DELETED, ef.OUT + ef.INCOMPLETE, ef.DELETED + ef.INCOMPLETE):
            assert os.stat(top).st_mode & 0o777 == 0o700, top
            for n in os.listdir(top):
                path = os.path.join(top, n)
                assert os.stat(path).st_mode & 0o777 == 0o600, path
                with open(path, "rb") as r:
                    got[os.path.basename(top), n] = r.read()
    return code, got, report.getvalue()


def selftest() -> None:
    """Check main() and its helpers on synthetic images.
    Covers: record joining, fixup, name cleaning, stream bounds, caps, read and write failures, output modes and geometry."""
    ef.CLUS = 8 * 512
    code, got, report = run_main(
        synthetic_record(0x00, "a.txt", b"gone")
        + synthetic_record(0x01, "a.txt", b"live")
        + synthetic_record(0x01, "a.txt", b"live2")
        + synthetic_record(0x00, "a.txt", b"gone-2")
        # Two deleted and one live: a swapped in-use test changes the count.
        + synthetic_compressed(synthetic_record(0x00, "z", b"x"))
        + synthetic_compressed(synthetic_record(0x00, "z", b"x"))
        + synthetic_compressed(synthetic_record(0x01, "z", b"x"))
    )
    assert code == 0, report
    assert got == {
        ("live", "a.txt"): b"live",
        ("live", "a.txt~2"): b"live2",
        ("deleted", "a.txt"): b"gone",
        ("deleted", "a.txt~2"): b"gone-2",
    }, got
    assert f"written in-use files: 2  (0.00 GiB, 9 B) -> {ef.OUT}\n" in report, report
    assert f"written deleted files: 2  (0.00 GiB, 10 B) -> {ef.DELETED}\n" in report, report
    assert "FILE records: 7 files (4 deleted) + 0 dirs + 0 extension records\n" in report, report
    assert "$DATA resident: 4 (2 deleted), non-resident: 0 (0 deleted), " in report, report
    assert "compression-skipped: 3 (2 deleted)\n" in report, report

    # Characters other than letters, digits and " ._-()[]" become "_", so a name cannot leave its output directory.
    code, got, report = run_main(synthetic_record(0x01, "../ż:b", b"x"))
    assert code == 0, report
    assert got == {("live", ".._ż_b"): b"x"}, got

    rec = synthetic_record
    extent = synthetic_extent
    cut = synthetic_cut
    rent = synthetic_torn
    seq1 = 1 << 48
    alist = struct.pack("<II", 0x20, 0x18) + bytes(0x10)  # an $ATTRIBUTE_LIST of no entries
    # clusters of the A, B and C bytes, past the records
    a = 12
    b = 13
    c = 14
    bad_name = rec(0x01, "", None, num=33, base=seq1 | 32)
    struct.pack_into("<H", bad_name, 0x38 + 0x14, 0xFFFF)  # a $FILE_NAME value past the record end
    bad_size = rec(0x01, "cut-res", b"xy", num=39)
    struct.pack_into("<I", bad_size, 0xA8 + 0x10, 5000)  # a resident value past the record end
    image = b"".join(
        (
            # Extents out of order, ahead of their base record.
            rec(0x01, "", None, extent(2, 0, c), num=17, base=seq1 | 2),
            rec(0x01, "", None, extent(1, 0, b), num=1, base=seq1 | 2),
            rec(0x01, "joined", None, alist + extent(0, 2 * ef.CLUS + 5, a), num=2),
            # Name and all of $DATA in an extension record.
            rec(0x01, "", None, alist, num=3),
            rec(0x01, "named", None, extent(0, 3, c), num=4, base=seq1 | 3),
            # An extent of another use, a freed one, and one past a gap.
            rec(0x01, "cut", None, alist + extent(0, 3 * ef.CLUS, a), num=5),
            rec(0x01, "", None, extent(1, 0, b), num=6, base=2 << 48 | 5),
            rec(0x00, "", None, extent(1, 0, b), num=7, base=seq1 | 5),
            rec(0x01, "", None, extent(2, 0, c), num=8, base=seq1 | 5),
            # No $DATA found, or only an extent past VCN 0.
            rec(0x01, "lost", None, alist, num=9),
            rec(0x01, "orphan", None, alist, num=10),
            rec(0x01, "", None, extent(1, 0, b), num=11, base=seq1 | 10),
            # A deleted file, one number past the reference its freed extent keeps.
            rec(0x00, "gone", None, alist + extent(0, ef.CLUS + 1, a), num=12, seq=2),
            rec(0x00, "", None, extent(1, 0, b), num=13, seq=2, base=seq1 | 12),
            # A cluster past the image end, a run at a negative offset, and a name that opens a directory.
            rec(0x01, "past-end", None, extent(0, 5, 100), num=14),
            rec(0x01, "wild", None, extent(0, 5, -1), num=15),
            rec(0x01, "..", b"x", num=16),
            # A name in a lost or freed extension record, or in one of another use, leaves its file nameless.
            rec(0x01, "", None, alist + extent(0, 3, a), num=18),
            rec(0x01, "", None, alist + extent(0, 3, b), num=19),
            rec(0x00, "x.bin", None, num=20, base=seq1 | 19),
            rec(0x01, "", None, alist + extent(0, 3, c), num=21),
            rec(0x01, "x.bin", None, num=22, base=2 << 48 | 21),
            # Extension records without a base record, alone and as a group out of order.
            rec(0x01, "orph", None, extent(0, 3, c), num=23, base=seq1 | 99),
            rec(0x01, "", None, extent(1, 0, b), num=24, base=seq1 | 98),
            rec(0x01, "", None, extent(0, ef.CLUS + 1, a), num=25, base=seq1 | 98),
            # An extension record of a directory stays with its directory.
            rec(0x03, "dir", None, alist, num=26),
            rec(0x01, "", None, extent(0, 3, c), num=27, base=seq1 | 26),
            # Extents after good bytes: an LCN below zero, an LCN past any seek, a cut $DATA header.
            rec(0x01, "below", None, alist + extent(0, 2 * ef.CLUS, a), num=28),
            rec(0x01, "", None, extent(1, 0, -1), num=29, base=seq1 | 28),
            rec(0x01, "far", None, alist + extent(0, 2 * ef.CLUS, a), num=30),
            rec(0x01, "", None, extent(1, 0, 1 << 62), num=31, base=seq1 | 30),
            rec(0x01, "", None, alist + extent(0, 3, b), num=32),
            bad_name,
            rec(0x01, "cut-ext", None, alist + extent(0, 2 * ef.CLUS, a), num=34),
            cut(rec(0x01, "", None, num=35, base=seq1 | 34)),
            # A cut $DATA header after a complete value, and as the only $DATA.
            cut(rec(0x01, "tail", b"kept", num=36)),
            cut(rec(0x01, "headless", None, num=37)),
            # A torn extension record, a run past the image end ahead of good runs, a cut resident value.
            rec(0x01, "rent", None, alist + extent(0, 2 * ef.CLUS, a), num=38),
            rent(rec(0x01, "", None, extent(1, 0, b), num=40, base=seq1 | 38)),
            rec(0x01, "short", None, extent(0, 2 * ef.CLUS, 100, a, b), num=41),
            rec(0x01, "after-end", None, extent(0, 2 * ef.CLUS, a, 100, b), num=42),
            bad_size,
        )
    ).ljust(a * ef.CLUS, b"\0")
    image += b"A" * ef.CLUS + b"B" * ef.CLUS + b"C" * ef.CLUS
    code, got, report = run_main(image)
    assert code == 1, report
    assert len(got.pop(("live-incomplete", "cut-res"))) == ef.REC - (0xA8 + 0x18), got
    assert got == {
        ("live", "joined"): b"A" * ef.CLUS + b"B" * ef.CLUS + b"C" * 5,
        ("live", "named"): b"CCC",
        ("live", "tail"): b"kept",
        ("deleted", "gone"): b"A" * ef.CLUS + b"B",
        ("live-incomplete", "cut"): b"A" * ef.CLUS,
        ("live-incomplete", "lost"): b"",
        ("live-incomplete", "orphan"): b"",
        ("live-incomplete", "past-end"): b"",
        ("live-incomplete", "wild"): b"",
        ("live-incomplete", "record-5"): b"",
        ("deleted-incomplete", "record-5"): b"",
        ("live-incomplete", "record-18"): b"AAA",
        ("live-incomplete", "record-19"): b"BBB",
        ("live-incomplete", "record-21"): b"CCC",
        ("live-incomplete", "orph"): b"CCC",
        ("live-incomplete", "record-98"): b"A" * ef.CLUS + b"B",
        ("live-incomplete", "below"): b"A" * ef.CLUS,
        ("live-incomplete", "far"): b"A" * ef.CLUS,
        ("live-incomplete", "record-32"): b"BBB",
        ("live-incomplete", "cut-ext"): b"A" * ef.CLUS,
        ("live-incomplete", "headless"): b"",
        ("live-incomplete", "rent"): b"A" * ef.CLUS + b"B" * ef.CLUS,
        ("live-incomplete", "short"): b"",
        ("live-incomplete", "after-end"): b"A" * ef.CLUS,
    }, got
    assert "FILE records: 22 files (1 deleted) + 1 dirs + 19 extension records\n" in report, report
    assert "stays as read): 1\n" in report, report
    assert "$DATA resident: 3 (0 deleted), non-resident: 21 (2 deleted), " in report, report
    assert "compression-skipped: 0 (0 deleted)\n" in report, report
    assert "written in-use files: 3 " in report, report
    assert "written incomplete in-use files: 20 " in report, report
    assert "written incomplete deleted files: 1 " in report, report
    assert "record 16: write failed: Is a directory\n" in report, report
    assert "write errors: 1\n" in report, report
    assert "no main $DATA found: 2\n" in report, report  # records 20 and 22 hold only a name
    assert "skipped by an exception: 0\n" in report, report

    # A $FILE_NAME value past the record end, a $FILE_NAME length that hides $DATA, and no memory left.
    unnamed = rec(0x01, "unnamed", b"x", num=50)
    struct.pack_into("<H", unnamed, 0x38 + 0x14, 0xFFFF)
    hidden = rec(0x01, "hidden", b"x", num=51)
    struct.pack_into("<I", hidden, 0x38 + 4, 0x300)

    def no_memory(f: BinaryIO, extents: list[ef.Extent]) -> NoReturn:
        raise MemoryError

    stream, ef.stream_pieces = ef.stream_pieces, no_memory
    code, got, report = run_main(
        unnamed
        + hidden
        + rec(0x01, "big", None, extent(0, 1, a), num=52)
        + rec(0x01, "next", b"kept", num=53)
    )
    ef.stream_pieces = stream
    assert code == 1, report
    assert got == {("live-incomplete", "record-50"): b"x", ("live", "next"): b"kept"}, got
    assert "record 52: skipped: MemoryError\n" in report, report
    assert "no main $DATA found: 1\n" in report, report  # record 51 keeps its name
    assert "skipped by an exception: 1\n" in report, report

    # No name found and no $ATTRIBUTE_LIST: clusters, a deleted value, a cut stream, a cut header.
    code, got, report = run_main(
        b"".join(
            (
                rec(0x01, "", None, extent(0, 3, a), num=110),
                rec(0x00, "", b"gone", num=111),
                rec(0x01, "", None, extent(0, 2 * ef.CLUS, a, 100), num=112),
                cut(rec(0x01, "", None, num=113)),
                # Compression keeps its own count. A record without $DATA is skipped.
                synthetic_compressed(rec(0x01, "", b"x", num=114)),
                rec(0x01, "", None, num=115),
                # Empty $DATA with no name: nothing to lose in these three.
                rec(0x01, "", b"", num=116),
                rec(0x00, "", b"", num=117),
                rec(0x01, "", None, extent(0, 0), num=118),
                # The same with a list, a tear, a cut header, an extension record and a lost base.
                rec(0x01, "", b"", alist, num=119),
                rent(rec(0x01, "", b"", num=120)),
                cut(rec(0x01, "", b"", num=121)),
                rec(0x01, "", b"", num=122),
                rec(0x01, "", None, num=130, base=seq1 | 122),
                rec(0x01, "", b"", num=123, base=seq1 | 96),
                # Written all the same: an extent past VCN 0, a second extent, a name. Compression is checked first.
                rec(0x01, "", None, extent(1, 0, a), num=124),
                rec(0x01, "", None, extent(0, 0) + extent(1, 0, a), num=125),
                rec(0x01, "empty", b"", num=126),
                synthetic_compressed(rec(0x01, "", b"", num=127)),
            )
        ).ljust(a * ef.CLUS, b"\0")
        + b"A" * ef.CLUS
    )
    assert code == 0, report
    assert got == {
        ("live-incomplete", "record-110"): b"AAA",
        ("deleted-incomplete", "record-111"): b"gone",
        ("live-incomplete", "record-112"): b"A" * ef.CLUS,
        ("live-incomplete", "record-113"): b"",
        ("live-incomplete", "record-119"): b"",
        ("live-incomplete", "record-120"): b"",
        ("live-incomplete", "record-121"): b"",
        ("live-incomplete", "record-122"): b"",
        ("live-incomplete", "record-96"): b"",
        ("live-incomplete", "record-124"): b"",
        ("live-incomplete", "record-125"): b"",
        ("live", "empty"): b"",
    }, got
    assert "$DATA resident: 7 (1 deleted), non-resident: 4 (0 deleted), " in report, report
    assert "compression-skipped: 2 (0 deleted)\n" in report, report
    assert "records skipped, no main $DATA found: 4\n" in report, report

    # A value across both sector ends, as stored, as torn in either sector and with a malformed array.
    seal, split = synthetic_sealed, synthetic_split
    value = b"\xff" * (ef.REC - 0xC0)  # the end marker rec() puts inside a long value changes nothing
    i = 510 - 0xC0
    malformed = seal(rec(0x01, "malformed", value, num=63))
    malformed[6] = 2
    code, got, report = run_main(
        seal(rec(0x01, "sealed", value, num=60))
        + rent(seal(rec(0x01, "first", value, num=61)))
        + rent(seal(rec(0x01, "second", value, num=62)), 2)
        + malformed
        # Fixup restores a $DATA type field at the first sector end. A tear in that sector hides the attribute.
        + rent(seal(split(rec(0x01, "header", None, num=64))), 2)
        + rent(seal(split(rec(0x01, "hidden", None, num=65))))
        # A tear with no name found, with nothing found, and in an extension record without a base.
        + rent(rec(0x01, "", b"kept", num=66))
        + rent(rec(0x01, "", None, num=67))
        + rent(rec(0x01, "", None, num=68, base=seq1 | 97))
    )
    assert code == 0, report
    assert got == {
        ("live", "sealed"): value,
        ("live-incomplete", "first"): value[:i] + b"\xee\xee" + value[i + 2 :],
        ("live-incomplete", "second"): value[:-2] + b"\xee\xee",
        ("live-incomplete", "malformed"): value[:i] + b"\x01\0" + value[i + 2 : -2] + b"\x01\0",
        ("live-incomplete", "header"): b"kept",
        ("live-incomplete", "hidden"): b"",
        ("live-incomplete", "record-66"): b"kept",
        ("live-incomplete", "record-67"): b"",
        ("live-incomplete", "record-97"): b"",
    }, got
    assert "stays as read): 8\n" in report, report
    assert "no main $DATA found: 0\n" in report, report

    # Bytes past the initialized size are zeros, even in a lost extent.
    code, got, report = run_main(
        b"".join(
            (
                rec(0x01, "raw", None, extent(0, 2 * ef.CLUS, a, b, init=ef.CLUS + 7), num=70),
                rec(0x01, "lost", None, alist + extent(0, 2 * ef.CLUS, a, init=ef.CLUS), num=71),
                rec(0x01, "blank", None, extent(0, 5, a, init=0), num=72),
                rec(0x01, "past", None, extent(0, 3, a, init=ef.CLUS), num=73),
                # The initialized size counts in the extent at VCN 0 alone.
                rec(0x01, "joined", None, alist + extent(0, 2 * ef.CLUS, a, init=ef.CLUS + 3), num=74),
                rec(0x01, "", None, extent(1, 0, b, init=2 * ef.CLUS), num=75, base=seq1 | 74),
                # A stream cut ahead of that size, and sizes that no image can hold.
                rec(0x01, "short", None, extent(0, 2 * ef.CLUS, a, 100, init=ef.CLUS + 5), num=76),
                rec(0x01, "wide", None, extent(0, 1 << 62, a, init=5), num=77),
                rec(0x01, "wider", None, extent(0, 1 << 63, a, init=5), num=78),
            )
        ).ljust(a * ef.CLUS, b"\0")
        + b"A" * ef.CLUS
        + b"B" * ef.CLUS
    )
    assert code == 0, report
    assert got == {
        ("live", "raw"): b"A" * ef.CLUS + b"B" * 7 + bytes(ef.CLUS - 7),
        ("live", "lost"): b"A" * ef.CLUS + bytes(ef.CLUS),
        ("live", "blank"): bytes(5),
        ("live", "past"): b"AAA",
        ("live", "joined"): b"A" * ef.CLUS + b"BBB" + bytes(ef.CLUS - 3),
        ("live-incomplete", "short"): b"A" * ef.CLUS,
        ("live-incomplete", "wide"): b"AAAAA",
        ("live-incomplete", "wider"): b"AAAAA",
    }, got

    # Two extents at one VCN: the first in scan order is read and the file is incomplete.
    code, got, report = run_main(
        b"".join(
            (
                rec(0x01, "stale", None, alist + extent(0, 2 * ef.CLUS, a), num=80),
                rec(0x01, "", None, extent(1, 0, b), num=81, base=seq1 | 80),
                rec(0x01, "", None, extent(1, 0, c), num=82, base=seq1 | 80),
                rec(0x01, "twin", None, alist + extent(0, ef.CLUS, a), num=83),
                rec(0x01, "", None, extent(0, ef.CLUS, b), num=84, base=seq1 | 83),
                # An overlap, and a stale pair past a gap that stream_pieces() never reaches.
                rec(0x01, "lap", None, alist + extent(0, 2 * ef.CLUS, a, b), num=85),
                rec(0x01, "", None, extent(1, 0, c), num=86, base=seq1 | 85),
                rec(0x01, "gap", None, alist + extent(0, ef.CLUS, a), num=87),
                rec(0x01, "", None, extent(5, 0, b), num=88, base=seq1 | 87),
                rec(0x01, "", None, extent(5, 0, c), num=89, base=seq1 | 87),
                # An extent with no runs still holds its first VCN.
                rec(0x01, "empty", None, alist + extent(0, ef.CLUS), num=90),
                rec(0x01, "", None, extent(0, ef.CLUS, a), num=91, base=seq1 | 90),
                # A resident value on either side of an extent, beside a value, and past a gap.
                rec(0x01, "value-first", b"kept", alist, num=92),
                rec(0x01, "", None, extent(0, 3, a), num=93, base=seq1 | 92),
                rec(0x01, "value-last", None, alist + extent(0, 3, a), num=94),
                rec(0x01, "", b"kept", num=95, base=seq1 | 94),
                rec(0x01, "values", b"kept", alist, num=96),
                rec(0x01, "", b"old", num=97, base=seq1 | 96),
                rec(0x01, "value-gap", b"kept", alist, num=98),
                rec(0x01, "", None, extent(1, 0, b), num=99, base=seq1 | 98),
                # A freed extension record on the same VCN stays out of the file.
                rec(0x01, "freed", None, alist + extent(0, 2 * ef.CLUS, a), num=100),
                rec(0x01, "", None, extent(1, 0, b), num=101, base=seq1 | 100),
                rec(0x00, "", None, extent(1, 0, c), num=102, base=seq1 | 100),
            )
        ).ljust(a * ef.CLUS, b"\0")
        + b"A" * ef.CLUS
        + b"B" * ef.CLUS
        + b"C" * ef.CLUS
    )
    assert code == 0, report
    assert got == {
        ("live-incomplete", "stale"): b"A" * ef.CLUS + b"B" * ef.CLUS,
        ("live-incomplete", "twin"): b"A" * ef.CLUS,
        ("live-incomplete", "lap"): b"A" * ef.CLUS + b"B" * ef.CLUS,
        ("live-incomplete", "gap"): b"A" * ef.CLUS,
        ("live-incomplete", "empty"): b"A" * ef.CLUS,
        ("live-incomplete", "value-first"): b"kept",
        ("live-incomplete", "value-last"): b"AAA",
        ("live-incomplete", "values"): b"kept",
        ("live-incomplete", "value-gap"): b"kept",
        ("live", "freed"): b"A" * ef.CLUS + b"B" * ef.CLUS,
        ("deleted-incomplete", "record-100"): b"",
    }, got

    # A real partition start keeps a negative LCN inside the image, so the seek does not fail.
    with tempfile.TemporaryFile() as f:
        f.write(b"X" * ef.CLUS + b"A" * ef.CLUS)
        ef.PART = ef.CLUS
        wild = rec(0x01, "", None, extent(0, ef.CLUS, -1))
        assert ef.stream_pieces(f, ef.data_extents([wild])[0]) == ([], False)  # type: ignore[list-item]
        ef.PART = 0

    # Streams up to the image size, and larger ones with the initialized size below or above it.
    size = (a + 1) * ef.CLUS
    wild = extent(0, size + 1, None)
    struct.pack_into("<Q", wild, 0x41, 1 << 28)  # a sparse run of 1 TiB
    code, got, report = run_main(
        b"".join(
            (
                rec(0x01, "hole", None, extent(0, 3 * ef.CLUS, a, None, a), num=120),
                rec(0x01, "equal", None, extent(0, size, None, init=ef.CLUS), num=121),
                rec(0x01, "tail", None, extent(0, size + 1, a, init=5), num=122),
                rec(0x01, "wild", None, wild, num=123),
                rec(0x01, "after", None, extent(0, size + 1, a, None, a), num=124),
                # Clusters read twice can reach a size that no image holds.
                rec(0x01, "linked", None, extent(0, size + 1, *[a] * (a + 2)), num=125),
                rec(0x01, "gap", None, extent(0, size + 1, a, None, a, init=2 * ef.CLUS + 5), num=126),
            )
        ).ljust(a * ef.CLUS, b"\0")
        + b"A" * ef.CLUS
    )
    assert code == 0, report
    assert got == {
        ("live", "hole"): b"A" * ef.CLUS + bytes(ef.CLUS) + b"A" * ef.CLUS,
        ("live", "equal"): bytes(size),
        ("live-incomplete", "tail"): b"AAAAA",
        ("live-incomplete", "wild"): b"",
        ("live-incomplete", "after"): b"",
        ("live-incomplete", "linked"): b"",
        ("live-incomplete", "gap"): b"A" * ef.CLUS + bytes(ef.CLUS) + b"AAAAA",
    }, got
    assert f"written in-use files: 2  (0.00 GiB, {3 * ef.CLUS + size} B) -> {ef.OUT}\n" in report, report

    # 1 TiB of zeros takes no memory, no disk and none of the size cap.
    with tempfile.TemporaryFile() as f, tempfile.TemporaryFile() as w:
        f.write(bytes(range(16)))
        f.truncate(1 << 41)
        wide = extent(0, 1 << 40, None)
        struct.pack_into("<Q", wide, 0x41, 1 << 28)
        pieces, whole = ef.stream_pieces(f, ef.data_extents([rec(0x01, "", None, wide)])[0])  # type: ignore[list-item]
        assert whole and sum(n for _, n in pieces) == 1 << 40, pieces
        ef.write_stream(f, pieces, w)
        stat = os.fstat(w.fileno())
        assert stat.st_size == 1 << 40 and stat.st_blocks * 512 < 1 << 20, stat
        # A piece longer than a chunk, zeros between clusters, and zeros at the end.
        ef.CH, chunk = 4, ef.CH
        w.seek(0)
        w.truncate()
        ef.write_stream(f, [(2, 5), (None, 3), (9, 6), (None, 2)], w)
        ef.CH = chunk
        w.seek(0)
        assert w.read() == bytes(range(2, 7)) + bytes(3) + bytes(range(9, 15)) + bytes(2)

    # A wild run past the image and clusters reaching the cap cost only their own record.
    wild = extent(0, 0x7878787878787878, a)
    wild[0x40:0x48] = b"\x16" + (1 << 40).to_bytes(6, "little") + bytes([a])  # 2^40 clusters
    ef.MAXSZ, cap = 4 * ef.CLUS, ef.MAXSZ
    code, got, report = run_main(
        b"".join(
            (
                rec(0x01, "wild", None, wild, num=127),
                rec(0x01, "large", None, extent(0, 4 * ef.CLUS, *[a] * 4), num=128),
                rec(0x01, "blank", None, extent(0, 5 * ef.CLUS, a, init=0), num=129),
                rec(0x01, "next", None, extent(0, 3 * ef.CLUS, a, a, a), num=130),
                rec(0x01, "last", None, extent(0, ef.CLUS, a), num=131),
                rec(0x01, "late", b"x", num=132),
            )
        ).ljust(a * ef.CLUS, b"\0")
        + b"A" * 8 * ef.CLUS
    )
    ef.MAXSZ = cap
    assert code == 1, report
    assert got == {
        ("live-incomplete", "wild"): b"",
        ("live-incomplete", "large"): b"",
        ("live", "blank"): bytes(5 * ef.CLUS),
        ("live", "next"): b"A" * 3 * ef.CLUS,
        ("live", "last"): b"A" * ef.CLUS,
    }, got
    assert f"MAXSZ={4 * ef.CLUS} B, FILE records left out of this report: 1\n" in report, report

    # Records read before a cap stay out of the left-out count. A cap hit on the last record changes nothing.
    mixed = rec(0x03, "dir", None, num=150) + rec(0x01, "", None, num=151, base=seq1 | 150)
    mixed += b"".join(rec(0x01, name, b"x", num=152 + i) for i, name in enumerate("pqrst"))
    files = ef.MAXF
    limits = [
        (2, cap, 2, "MAXF=2 files, FILE records left out of this report: 3\n"),
        (files, 1, 1, "MAXSZ=1 B, FILE records left out of this report: 4\n"),
        (1, 1, 1, "MAXF=1 files and MAXSZ=1 B, FILE records left out of this report: 4\n"),
        (5, 5, 5, ""),
    ]
    for ef.MAXF, ef.MAXSZ, kept, stop in limits:
        code, got, report = run_main(mixed)
        assert code == bool(stop) and len(got) == kept, report
        assert f"{kept} files (0 deleted) + 1 dirs + 1 extension records\n" in report, report
        assert f"  stopped by {stop}" in report if stop else "stopped" not in report, report
    ef.MAXF, ef.MAXSZ = files, cap

    # A failed read keeps the bytes before it and leaves out the hole ahead of it.
    class Failing(io.BytesIO):
        def read(self, n: int | None) -> bytes:  # type: ignore[override]
            if self.tell() >= ef.CLUS:
                raise error
            return super().read(n)

    for error in (OSError("injected"), MemoryError()):
        with tempfile.TemporaryFile() as w:
            pieces = [(0, ef.CLUS), (None, ef.CLUS), (ef.CLUS, ef.CLUS)]
            assert ef.write_stream(Failing(b"A" * 2 * ef.CLUS), pieces, w) == ef.CLUS
            w.seek(0)
            assert w.read() == b"A" * ef.CLUS

    # A read that falls short moves a file to the incomplete directory under a free name.
    def past_end(f: BinaryIO, extents: list[ef.Extent]) -> tuple[list[ef.Piece], bool]:
        return [(a * ef.CLUS, ef.CLUS), (None, ef.CLUS), (f.seek(0, os.SEEK_END), ef.CLUS)], True

    stream, ef.stream_pieces = ef.stream_pieces, past_end
    code, got, report = run_main(
        b"".join(
            (
                rent(rec(0x01, "same", b"kept", num=140)),
                rec(0x01, "same", None, extent(0, 1, a), num=141),
                rec(0x00, "gone", None, extent(0, 1, a), num=142),
                rec(0x01, "cut", None, alist + extent(0, 1, a), num=143),
                rec(0x01, "", None, extent(0, 1, a), num=144, base=seq1 | 143),
                rec(0x01, "next", b"kept", num=145),
            )
        ).ljust(a * ef.CLUS, b"\0")
        + b"A" * ef.CLUS
    )
    ef.stream_pieces = stream
    assert code == 1, report
    assert got == {
        ("live-incomplete", "same"): b"kept",
        ("live-incomplete", "same~2"): b"A" * ef.CLUS,
        ("deleted-incomplete", "gone"): b"A" * ef.CLUS,
        ("live-incomplete", "cut"): b"A" * ef.CLUS,
        ("live", "next"): b"kept",
    }, got
    assert "record 141: read failed\n" in report, report
    assert "record 142: read failed\n" in report, report
    assert "record 143: read failed\n" in report, report
    assert f"written incomplete in-use files: 3  (0.00 GiB, {2 * ef.CLUS + 4} B) -> " in report, report
    assert f"written incomplete deleted files: 1  (0.00 GiB, {ef.CLUS} B) -> " in report, report
    assert "written in-use files: 1  (0.00 GiB, 4 B) -> " in report, report
    assert "write errors: 0\n" in report, report
    assert "read errors, files cut short: 3\n" in report, report

    # Any one nonempty output directory stops the run, and the message names it.
    with tempfile.TemporaryDirectory() as d:
        ef.OUT, ef.DELETED = os.path.join(d, "live"), os.path.join(d, "deleted")
        for top in (ef.OUT, ef.DELETED, ef.OUT + ef.INCOMPLETE, ef.DELETED + ef.INCOMPLETE):
            os.makedirs(top)
            old = os.path.join(top, "old")
            with open(old, "wb"):
                pass
            try:
                ef.main()
            except SystemExit as e:
                assert str(e).endswith(f"away: {top}"), e
            else:
                raise AssertionError("nonempty output directory accepted")
            os.remove(old)
    with tempfile.TemporaryFile() as f:
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        boot[0x0B:0x0D] = struct.pack("<H", 512)
        boot[0x0D] = 2
        boot[0x30:0x38] = struct.pack("<Q", 3)
        boot[510:] = b"\x55\xaa"
        f.write(bytes(1024) + boot + bytes(8192))

        def geometry_with(**variables: str) -> tuple[int, int, int] | str:
            """Return PART, CLUS and MFT_OFF for these variables, or the message of a stopped run."""
            for name in ("S11_NTFS_PART_LBA", "S11_NTFS_CLUSTER", "S11_NTFS_MFT_LCN"):
                os.environ.pop(name, None)
            os.environ.update(variables)
            try:
                ef.geometry(f)
            except SystemExit as e:
                return str(e)
            return ef.PART, ef.CLUS, ef.MFT_OFF

        assert geometry_with(
            S11_NTFS_PART_LBA="2",
        ) == (1024, 1024, 1024 + 3 * 1024)
        assert "no NTFS boot sector" in geometry_with()
        assert "no NTFS boot sector" in geometry_with(S11_NTFS_CLUSTER="2")
        assert "no NTFS boot sector" in geometry_with(S11_NTFS_PART_LBA="1")
        assert geometry_with(
            S11_NTFS_PART_LBA="1",
            S11_NTFS_CLUSTER="1",
            S11_NTFS_MFT_LCN="4",
        ) == (512, 512, 512 + 4 * 512)
        assert geometry_with(
            S11_NTFS_PART_LBA="2",
            S11_NTFS_MFT_LCN="1",
        ) == (1024, 1024, 2048)
        assert geometry_with(
            S11_NTFS_PART_LBA="2",
            S11_NTFS_CLUSTER="1",
        ) == (1024, 512, 1024 + 3 * 512)
        assert "bad NTFS geometry" in geometry_with(S11_NTFS_PART_LBA="2", S11_NTFS_CLUSTER="3")
        assert "bad NTFS geometry" in geometry_with(S11_NTFS_PART_LBA="2", S11_NTFS_CLUSTER="0")
        assert "bad NTFS geometry" in geometry_with(S11_NTFS_PART_LBA="2", S11_NTFS_MFT_LCN="9")
        assert geometry_with(S11_NTFS_MFT_LCN="x") == "S11_NTFS_MFT_LCN=x: expected a decimal number"
    print("selftest OK")


if __name__ == "__main__":
    selftest()

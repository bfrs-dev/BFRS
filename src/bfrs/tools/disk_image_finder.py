"""Read-only, bounded disk-image candidate detection.

This is an independent first-stage scanner. A boot sector or container magic
is evidence, not proof of an intact embedded image. No recovery is performed.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from heapq import merge
import os
from pathlib import Path
import re
import struct
import sys
import time
import zlib

SECTOR = 512
HEADER = 65536
IMAGE_EXT = re.compile(
    r"\.(?:img|ima|dd|raw|iso|dmg|e\d\d|ex\d\d|aff|afd|aff4|vhdx?|vmdk|"
    r"vdi|qcow2?|hdd|v2i|pqi|tibx?|gho|ghs|mrimg|wim|esd|ad1|001|bin|dsk|imgc)$", re.I
)
IMAGE_NAME = re.compile(
    r"pendrive|pen[ _-]?drive|flash[ _-]?drive|usb[ _-]?disk|obraz|"
    r"backup|kopia|ghost|disk[ _-]?image|disk[ _-]?dump|snapshot|"
    r"(?:^|[ _.-])usb(?:[ _.-]|$)", re.I
)
ARCHIVE = re.compile(r"\.(?:zip|7z|rar|tar|gz|bz2|xz|zst|cab)$", re.I)
MAGICS = (
    (b"EVF\x09\r\n\xff\x00", "EWF"),
    (b"EVF2\r\n\x81\x00", "EWF2"),
    (b"AFF10\r\n\x00", "AFF"),
    (b"QFI\xfb", "QCOW"),
    (b"KDMV", "VMDK"),
    (b"vhdxfile", "VHDX"),
    (b"conectix", "VHD"),
    (b"# Disk DescriptorFile", "VMDK_DESCRIPTOR"),
)
# Search only possible sector-start and sector-end bytes, rather than every
# occurrence of a short signature in the entire chunk.
START_RE = re.compile(b"[" + re.escape(bytes(sorted({s[0] for s, _ in MAGICS} | {ord("E")}))) + b"]")
END_RE = re.compile(b"\x55")


@dataclass(frozen=True)
class Finding:
    kind: str
    status: str
    offset: int = 0
    declared_bytes: int | None = None
    detail: str = ""


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data, offset):
    return struct.unpack_from("<Q", data, offset)[0]


def _structure(kind, length, available, detail):
    if length > available:
        return Finding(kind, "IMAGE_FRAGMENT", declared_bytes=length,
                       detail=detail + "; declared size exceeds available bytes")
    return Finding(kind, "STRUCTURE_VALID", declared_bytes=length, detail=detail)


def boot_sector(data: bytes, available: int) -> Finding | None:
    """Validate bounded BPB geometry; never infer a complete image from it."""
    if len(data) < 512 or data[510:512] != b"\x55\xaa" or data[0] not in (0xEB, 0xE9):
        return None
    if data[3:11] == b"EXFAT   ":
        shift, cluster_shift = data[108], data[109]
        if not (9 <= shift <= 12 and cluster_shift <= 25 - shift):
            return None
        total, fat, fat_len, heap, count, root = (
            _u64(data, 72), _u32(data, 80), _u32(data, 84),
            _u32(data, 88), _u32(data, 92), _u32(data, 96))
        if (not any(data[11:64]) and data[110] in (1, 2) and fat >= 24
                and fat_len and fat + fat_len * data[110] <= heap
                and count and heap + (count << cluster_shift) <= total
                and 2 <= root < count + 2
                and fat_len * (1 << shift) >= (count + 2) * 4):
            return _structure("exFAT", total << shift, available, "BPB geometry only")
        return None
    bps, spc = _u16(data, 11), data[13]
    if bps not in (512, 1024, 2048, 4096) or spc not in (1, 2, 4, 8, 16, 32, 64, 128):
        return None
    if data[3:11] == b"NTFS    ":
        total, mft, mirror = _u64(data, 40), _u64(data, 48), _u64(data, 56)
        if (total > spc and 0 < mft < total // spc
                and 0 < mirror < total // spc and _u16(data, 14) == 0
                and data[16] == 0 and _u16(data, 17) == 0):
            return _structure("NTFS", total * bps, available, "BPB geometry only")
        return None
    reserved, fats, roots = _u16(data, 14), data[16], _u16(data, 17)
    total16, total32 = _u16(data, 19), _u32(data, 32)
    fat16, fat32 = _u16(data, 22), _u32(data, 36)
    total, fat = total16 or total32, fat16 or fat32
    if not (reserved and fats in (1, 2) and total and fat
            and not (total16 and total32)
            and data[21] in (0xF0, *range(0xF8, 0x100))):
        return None
    first = reserved + fats * fat + (roots * 32 + bps - 1) // bps
    clusters = (total - first) // spc
    if clusters <= 0 or clusters >= 0x0FFFFFF5:
        return None
    kind, bits = ("FAT12", 12) if clusters < 4085 else (
        ("FAT16", 16) if clusters < 65525 else ("FAT32", 32))
    if kind == "FAT32":
        if roots or fat16 or reserved < 2 or not 2 <= _u32(data, 44) < clusters + 2:
            return None
    elif not roots or not fat16:
        return None
    if fat * bps * 8 < (clusters + 2) * bits:
        return None
    return _structure(kind, total * bps, available, "BPB and FAT capacity")


def mbr_sector(data: bytes, available: int) -> Finding | None:
    if len(data) < 512 or data[510:512] != b"\x55\xaa" or boot_sector(data, available):
        return None
    partitions = []
    for i in range(4):
        entry = data[446 + i * 16:462 + i * 16]
        if not any(entry):
            continue
        start, length = _u32(entry, 8), _u32(entry, 12)
        if (entry[0] not in (0, 0x80) or not entry[4] or not start or not length
                or start + length > 2**32):
            return None
        partitions.append((start, start + length, entry[4]))
    if not partitions:
        return None
    partitions.sort()
    if any(a[1] > b[0] for a, b in zip(partitions, partitions[1:])):
        return None
    kind = "PROTECTIVE_MBR" if any(p[2] == 0xEE for p in partitions) else "MBR"
    return _structure(kind, max(p[1] for p in partitions) * 512, available,
                      "partition entries only; child filesystems not verified")


def gpt_header(data: bytes, sector_size: int = 512) -> Finding | None:
    if len(data) < 92 or data[:8] != b"EFI PART":
        return None
    size, expected = _u32(data, 12), _u32(data, 16)
    if not 92 <= size <= min(sector_size, len(data)):
        return None
    header = bytearray(data[:size])
    header[16:20] = bytes(4)
    if zlib.crc32(header) != expected or _u32(data, 20) != 0:
        return None
    current, backup, first, last = (_u64(data, x) for x in (24, 32, 40, 48))
    count, entry_size = _u32(data, 80), _u32(data, 84)
    if not (current and backup and current != backup and 0 < first <= last
            and last < max(current, backup) and count and entry_size >= 128
            and entry_size % 128 == 0):
        return None
    return Finding("GPT_HEADER", "STRUCTURE_VALID", detail="header CRC32 valid; entry array not verified")


def container_signature(data: bytes) -> Finding | None:
    for magic, kind in MAGICS:
        if data.startswith(magic):
            if kind == "QCOW" and (len(data) < 8 or int.from_bytes(data[4:8], "big") not in (1, 2, 3)):
                return None
            if kind == "VMDK" and (len(data) < 8 or _u32(data, 4) not in (1, 2, 3)):
                return None
            return Finding(kind, "SIGNATURE_ONLY")
    if len(data) >= 68 and data[64:68] == b"\x7f\x10\xda\xbe":
        return Finding("VDI", "SIGNATURE_ONLY")
    return None


def inspect_header(data: bytes, size: int, footer: bytes = b"") -> list[Finding]:
    """Inspect a bounded file prefix, optional 512-byte footer and actual size."""
    hits = []
    for candidate in (boot_sector(data, size), mbr_sector(data, size), container_signature(data)):
        if candidate:
            hits.append(candidate)
    for position in (512, 4096):
        candidate = gpt_header(data[position:position + 4096], position)
        if candidate:
            hits.append(Finding(candidate.kind, candidate.status, position, detail=candidate.detail))
    if len(data) >= 32775 and data[32768] in (0, 1, 2, 3, 255) and data[32769:32775] == b"CD001\x01":
        hits.append(Finding("ISO9660", "SIGNATURE_ONLY", 32768))
    if len(footer) == 512:
        for magic, kind in ((b"conectix", "VHD_FOOTER"), (b"koly", "DMG_FOOTER")):
            if footer.startswith(magic):
                hits.append(Finding(kind, "SIGNATURE_ONLY", size - 512))
    return hits


def name_findings(name: str, size: int, minimum: int) -> list[Finding]:
    hits = []
    if IMAGE_EXT.search(name) or IMAGE_NAME.search(name):
        hits.append(Finding("IMAGE_NAME", "NAME_ONLY"))
    if size >= minimum and ARCHIVE.search(name):
        hits.append(Finding("ARCHIVE", "NAME_ONLY", detail="archive not opened"))
    if size >= minimum and not Path(name).suffix:
        hits.append(Finding("EXTENSIONLESS", "NAME_ONLY"))
    return hits


def scan_aligned_block(data: bytes, base: int, total: int):
    """Scan sector-aligned candidates in an aligned block.

    Caller supplies a sector-aligned base and whole sectors (except final block).
    A block is not assumed to be the start of an image. No candidate is confirmed.
    """
    if base % SECTOR:
        raise ValueError("block base must be sector aligned")
    def start_candidates():
        for match in START_RE.finditer(data[::SECTOR]):
            start = match.start() * SECTOR
            sector = data[start:start + SECTOR]
            candidate = (gpt_header(sector) if sector.startswith(b"EFI PART")
                         else container_signature(sector))
            if candidate:
                yield Finding(candidate.kind, candidate.status, base + start,
                              candidate.declared_bytes, candidate.detail)

    def end_candidates():
        for match in END_RE.finditer(data[510::SECTOR]):
            start = match.start() * SECTOR
            if data[start + 511:start + 512] != b"\xaa":
                continue
            sector = data[start:start + SECTOR]
            candidate = boot_sector(sector, total - base - start)
            if candidate is None:
                candidate = mbr_sector(sector, total - base - start)
            if candidate:
                yield Finding(candidate.kind, candidate.status, base + start,
                              candidate.declared_bytes, candidate.detail)

    yield from merge(start_candidates(), end_candidates(), key=lambda hit: hit.offset)


def _scan_file(path: Path, minimum: int, names_only: bool, *, explicit: bool = False):
    size = path.stat().st_size
    hits = name_findings(path.name, size, minimum)
    yield from hits
    if names_only or not size or (size < minimum and not hits and not explicit):
        return
    with path.open("rb") as stream:
        data = stream.read(HEADER)
        footer = b""
        if size >= 512:
            stream.seek(-512, os.SEEK_END)
            footer = stream.read(512)
    yield from inspect_header(data, size, footer)


def main(argv=None, *, should_stop=None, progress_callback=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="new JSONL report")
    parser.add_argument("--raw", action="store_true", help="scan raw aligned sectors of a file")
    parser.add_argument("--names-only", action="store_true")
    parser.add_argument("--validate", action="store_true", help="secondary validation and host classification in raw mode")
    parser.add_argument("--mft", action="store_true", help="optional NTFS filename and extent correlation in raw mode")
    parser.add_argument("--min-mib", type=int, default=16)
    args = parser.parse_args(argv)
    source, out = args.source.resolve(), args.out.resolve()
    if args.min_mib < 1:
        parser.error("--min-mib must be positive")
    if not (source.is_file() or source.is_dir()):
        parser.error("source must exist")
    if args.raw and (not source.is_file() or args.names_only):
        parser.error("--raw requires a file and cannot be combined with --names-only")
    if (args.validate or args.mft) and not args.raw:
        parser.error("--validate and --mft require --raw")
    if out == source or (source.is_dir() and source in out.parents):
        parser.error("output must be outside source")
    minimum = args.min_mib * 1024 * 1024
    scanned = hits = errors = bytes_read = 0
    started = last = time.monotonic()
    status = "complete"
    total = source.stat().st_size if args.raw else 0
    with out.open("x", encoding="utf-8") as report:
        def emit(row):
            report.write(json.dumps(row, ensure_ascii=True) + "\n")
        def finding(path, item):
            nonlocal hits
            hits += 1
            emit({"type": "finding", "source": str(path), **asdict(item)})
        def error(exc):
            nonlocal errors
            errors += 1
            emit({"type": "error", "message": str(exc)})
        def progress():
            nonlocal last
            now = time.monotonic()
            if progress_callback is not None:
                progress_callback({"items": scanned, "hits": hits, "errors": errors})
            if now - last >= 10:
                print(f"items={scanned:,} raw_bytes={bytes_read:,} hits={hits:,} errors={errors:,}",
                      file=sys.stderr, flush=True)
                report.flush()
                last = now
        emit({"type": "scan", "source": str(source), "raw": args.raw,
              "min_mib": args.min_mib, "names_only": args.names_only,
              "schema_version": 2, "validate": args.validate, "mft": args.mft})
        try:
            if args.raw:
                with source.open("rb") as stream, source.open("rb") as secondary:
                    from bfrs.tools.disk_image_validation import discover_host, validate_candidate
                    host = discover_host(secondary, total) if args.validate or args.mft else {}
                    owner_index = None
                    if args.mft:
                        from bfrs.tools.disk_image_mft import build_owner_index
                        owner_index = build_owner_index(source, host, emit)
                    while data := stream.read(16 * 1024 * 1024):
                        for item in scan_aligned_block(data, bytes_read, total):
                            if args.validate:
                                item = validate_candidate(secondary, total, item, host)
                            finding(source, item)
                            if owner_index is not None and host.get(item.offset) != item.kind:
                                for owner in owner_index.lookup(item.offset):
                                    emit({"type": "file_association", "offset": item.offset,
                                          "kind": item.kind, **owner})
                        bytes_read += len(data)
                        scanned += 1
                        progress()
            else:
                single_file = source.is_file()

                def paths():
                    if single_file:
                        yield source
                    else:
                        for base, _, names in os.walk(source, followlinks=False, onerror=error):
                            for name in names:
                                yield Path(base) / name
                for path in paths():
                    if should_stop is not None and should_stop():
                        raise KeyboardInterrupt
                    try:
                        if path.is_symlink() or not path.is_file():
                            continue
                        scanned += 1
                        for item in _scan_file(path, minimum, args.names_only, explicit=single_file):
                            finding(path, item)
                    except OSError as exc:
                        error(f"{path}: {exc}")
                    progress()
        except KeyboardInterrupt:
            status = "interrupted"
        except OSError as exc:
            error(exc)
            status = "failed"
        if status == "complete" and errors:
            status = "complete_with_errors"
        emit({"type": "summary", "status": status, "items": scanned, "hits": hits,
              "errors": errors, "raw_bytes": bytes_read, "elapsed_seconds": time.monotonic() - started})
    print(f"{status}: {hits} findings; {errors} errors; report: {out}")
    return 130 if status == "interrupted" else (0 if status == "complete" else 1)


if __name__ == "__main__":
    raise SystemExit(main())

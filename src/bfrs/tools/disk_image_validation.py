"""Bounded secondary validation of disk-image candidates.

A valid boot sector and secondary metadata do not prove that the entire
volume is intact or contiguous. All reads are restricted to the source.
"""
from __future__ import annotations

from dataclasses import replace
import struct
import zlib

from bfrs.tools.disk_image_finder import (
    Finding, boot_sector, mbr_sector, gpt_header, _u16, _u32, _u64,
)

MAX_GPT_ARRAY = 4 * 1024 * 1024


def read_at(stream, size, offset, length):
    if offset < 0 or length < 0 or length > size - offset:
        return b""
    stream.seek(offset)
    data = stream.read(length)
    return data if len(data) == length else b""


def _mbr_partitions(data):
    for i in range(4):
        p = data[446 + i * 16:462 + i * 16]
        if len(p) == 16 and p[4]:
            yield p[4], _u32(p, 8), _u32(p, 12)


def _gpt_partitions(stream, size, sector_size, *, allow_missing_backup=False):
    """Return a fully CRC-checked primary GPT and its bounded entries."""
    h = read_at(stream, size, sector_size, sector_size)
    if not gpt_header(h, sector_size) or _u64(h, 24) != 1:
        return None
    backup, first, last = (_u64(h, p) for p in (32, 40, 48))
    lba, count, entry_size = _u64(h, 72), _u32(h, 80), _u32(h, 84)
    length = count * entry_size
    if ((backup >= size // sector_size and not allow_missing_backup) or first < 2 or lba < 2
            or not 0 < length <= MAX_GPT_ARRAY
            or lba * sector_size + length > first * sector_size):
        return None
    array = read_at(stream, size, lba * sector_size, length)
    if not array or zlib.crc32(array) != _u32(h, 88):
        return None
    parts = []
    for pos in range(0, length, entry_size):
        e = array[pos:pos + entry_size]
        if not any(e[:16]):
            continue
        start, end = _u64(e, 32), _u64(e, 40)
        if not first <= start <= end <= last or (end + 1) * sector_size > size:
            return None
        parts.append((start * sector_size, (end + 1) * sector_size))
    parts.sort()
    if any(a[1] > b[0] for a, b in zip(parts, parts[1:])):
        return None
    return parts, backup * sector_size, h


def _boot_backups(stream, size, start, end, boot, kind):
    """Yield matching backup boot sectors, not arbitrary sectors in a volume."""
    if kind == "NTFS":
        bps = _u16(boot, 11)
        positions = {end - bps, start + (_u64(boot, 40) - 1) * bps,
                     start + _u64(boot, 40) * bps}
    elif kind == "FAT32":
        bps = _u16(boot, 11)
        backup = _u16(boot, 50)
        positions = {start + backup * bps} if 0 < backup < _u16(boot, 14) else set()
    elif kind == "exFAT":
        positions = {start + 12 * (1 << boot[108])}
    else:
        positions = set()
    for pos in sorted(positions):
        if start < pos and pos + 512 <= end:
            other = read_at(stream, size, pos, 512)
            if other == boot:
                yield pos


def discover_host(stream, size, *, allow_missing_gpt_backup=False):
    """Map exact physical offsets to expected host structure types.

    Supports primary MBR (512-byte LBAs), CRC-checked GPT (512/4096),
    and unpartitioned filesystems. No blanket exclusion of partition ranges.
    Optional missing-backup mode still requires both primary CRCs and every
    occupied partition to fit inside the available image.
    """
    result = {}
    first = read_at(stream, size, 0, 512)
    if not first:
        return result
    partitions = []
    for sector_size in (512, 4096):
        gpt = _gpt_partitions(stream, size, sector_size, allow_missing_backup=allow_missing_gpt_backup)
        if gpt is None:
            continue
        partitions, backup_pos, primary = gpt
        result[sector_size] = "GPT_HEADER"
        backup = read_at(stream, size, backup_pos, sector_size)
        if (gpt_header(backup, sector_size)
                and _u64(backup, 24) == backup_pos // sector_size
                and _u64(backup, 32) == 1
                and backup[40:72] == primary[40:72]
                and backup[80:92] == primary[80:92]):
            result[backup_pos] = "GPT_HEADER"
        if mbr_sector(first, size) and any(t == 0xEE for t, _, _ in _mbr_partitions(first)):
            result[0] = "PROTECTIVE_MBR"
        break
    else:
        mbr = mbr_sector(first, size)
        if mbr and mbr.kind == "MBR" and mbr.status == "STRUCTURE_VALID":
            parts = [(start * 512, (start + count) * 512)
                     for t, start, count in _mbr_partitions(first)
                     if t not in (0x05, 0x0F, 0x85)]
            if parts:
                result[0] = "MBR"
                partitions = parts
        elif boot_sector(first, size):
            partitions = [(0, size)]
    for start, end in partitions:
        boot = read_at(stream, size, start, 512)
        hit = boot_sector(boot, end - start)
        if hit and (hit.status == "STRUCTURE_VALID"
                    or (hit.kind == "NTFS" and hit.declared_bytes == end - start + _u16(boot, 11))):
            result[start] = hit.kind
            for pos in _boot_backups(stream, size, start, end, boot, hit.kind):
                result[pos] = hit.kind
    return result


def _mft_record_ok(record, bps):
    """Check record magic, bounds and update-sequence fixups."""
    if len(record) < 48 or record[:4] != b"FILE" or len(record) % bps:
        return False
    usa, count = _u16(record, 4), _u16(record, 6)
    first, used, allocated = _u16(record, 20), _u32(record, 24), _u32(record, 28)
    if (count != len(record) // bps + 1 or usa < 8
            or usa + count * 2 > first or first < 48
            or first % 8 or not first + 4 <= used <= allocated == len(record)):
        return False
    return all(record[pos - 2:pos] == record[usa:usa + 2]
               for pos in range(bps, len(record) + 1, bps))


def _fat_reserved(data, kind, media):
    if kind == "FAT12":
        return len(data) >= 3 and data[:3] == bytes((media, 255, 255))
    if kind == "FAT16":
        return (len(data) >= 4 and _u16(data, 0) == 0xFF00 | media
                and _u16(data, 2) & 0x3FFF == 0x3FFF)
    return (len(data) >= 8 and _u32(data, 0) & 0x0FFFFFFF == (0x0FFFFF00 | media)
            and _u32(data, 4) & 0x03FFFFFF == 0x03FFFFFF)


def _secondary(stream, size, start, limit, boot, kind):
    """Return independent evidence, or no evidence; never read past limit."""
    def read(rel, length):
        return read_at(stream, min(size, limit), start + rel, length) if rel >= 0 else b""
    if kind == "NTFS":
        bps, spc = _u16(boot, 11), boot[13]
        code = struct.unpack_from("b", boot, 64)[0]
        record_size = code * bps * spc if code > 0 else (1 << -code if -16 <= code < 0 else 0)
        if not bps <= record_size <= 65536 or record_size % bps:
            return []
        evidence = []
        for field, label in ((48, "MFT record 0 fixups"), (56, "MFT mirror record fixups")):
            if _mft_record_ok(read(_u64(boot, field) * bps * spc, record_size), bps):
                evidence.append(label)
        return evidence
    if kind in ("FAT12", "FAT16", "FAT32"):
        bps, reserved, fats = _u16(boot, 11), _u16(boot, 14), boot[16]
        fat_len = _u16(boot, 22) or _u32(boot, 36)
        if not _fat_reserved(read(reserved * bps, 8), kind, boot[21]):
            return []
        evidence = ["FAT reserved entries"]
        if fats == 2 and _fat_reserved(read((reserved + fat_len) * bps, 8), kind, boot[21]):
            evidence.append("second FAT reserved entries")
        return evidence
    if kind == "exFAT":
        bps = 1 << boot[108]
        region = read(0, 12 * bps)
        if not region:
            return []
        checksum = 0
        for i, value in enumerate(region[:11 * bps]):
            if i not in (106, 107, 112):
                checksum = (((checksum >> 1) | ((checksum & 1) << 31)) + value) & 0xFFFFFFFF
        if all(_u32(region, pos) == checksum for pos in range(11 * bps, 12 * bps, 4)):
            return ["exFAT boot-region checksum"]
    return []


def validate_candidate(stream, size, hit, host=None):
    """Annotate raw hit; retain unconfirmed or fragmented evidence."""
    if host is not None and host.get(hit.offset) == hit.kind:
        return replace(hit, status="HOST_FILESYSTEM",
                       detail=hit.detail + "; matches source partition metadata")
    if hit.status != "STRUCTURE_VALID":
        return hit
    start = hit.offset
    boot = read_at(stream, size, start, 512)
    if not boot:
        return hit
    limit = min(size, start + hit.declared_bytes) if hit.declared_bytes is not None else size
    evidence = []
    if hit.kind == "MBR":
        for t, lba, count in _mbr_partitions(boot):
            child = start + lba * 512
            end = min(limit, child + count * 512)
            b = read_at(stream, end, child, 512)
            candidate = boot_sector(b, end - child)
            if candidate and candidate.status == "STRUCTURE_VALID":
                proof = _secondary(stream, size, child,
                                   min(end, child + candidate.declared_bytes), b, candidate.kind)
                if proof:
                    evidence.append(candidate.kind + " child: " + ", ".join(proof))
    elif hit.kind in ("FAT12", "FAT16", "FAT32", "NTFS", "exFAT"):
        evidence = _secondary(stream, size, start, limit, boot, hit.kind)
    if evidence:
        return replace(hit, status="METADATA_VALIDATED",
                       detail=hit.detail + "; " + "; ".join(evidence)
                       + "; complete contiguous image not established")
    return hit

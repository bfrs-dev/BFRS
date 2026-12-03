"""Read-only archive inventory and explicitly requested disk-image export.

ZIP member prefixes are inspected without extracting to a directory.
RAR/7z are optional metadata-only backends. No password guessing, recursive
decompression, automatic carving or use of archive names as output paths.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import zipfile
import zlib

from bfrs.tools.disk_image_finder import HEADER, inspect_header, name_findings

MIB = 1024 * 1024
MAX_CENTRAL = 64 * MIB
MAX_MEMBERS = 100000
BUFFER = MIB
ARCHIVE_SUFFIXES = {".zip", ".rar", ".7z", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}


def archive_kind(path):
    with path.open("rb") as stream:
        magic = stream.read(8)
    if magic.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP"
    if magic.startswith(b"Rar!\x1a\x07"):
        return "RAR"
    if magic.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7Z"
    suffix = path.suffix.casefold()
    if suffix in ARCHIVE_SUFFIXES:
        return {".rar": "RAR", ".7z": "7Z"}.get(suffix, "ZIP")
    return None


def zip_inventory_guard(stream):
    # CPython's EOCD reader includes ZIP64. Check limits before ZipFile
    # allocates the central directory. Refuse split and malformed archives.
    info = zipfile._EndRecData(stream)
    if info is None:
        raise zipfile.BadZipFile("central directory not found")
    if info[zipfile._ECD_DISK_NUMBER] or info[zipfile._ECD_DISK_START]:
        raise ValueError("multi-disk ZIP unsupported")
    count = info[zipfile._ECD_ENTRIES_TOTAL]
    if (count < 0 or count > MAX_MEMBERS
            or info[zipfile._ECD_ENTRIES_THIS_DISK] != count
            or not 0 <= info[zipfile._ECD_SIZE] <= MAX_CENTRAL):
        raise ValueError("ZIP central directory exceeds inventory limits")
    stream.seek(0)


def zip_regular(info):
    mode = stat.S_IFMT(info.external_attr >> 16) if info.create_system == 3 else 0
    return not info.is_dir() and mode in (0, stat.S_IFREG)


def names(name, size, minimum):
    return [h.kind for h in name_findings(name, size, minimum)]


def zip_rows(stream, *, minimum=16*MIB, budget=64*MIB, should_stop=None):
    zip_inventory_guard(stream)
    with zipfile.ZipFile(stream, "r") as archive:
        infos = archive.infolist()
        if len(infos) > MAX_MEMBERS:
            raise ValueError("too many ZIP members")
        for index, info in enumerate(infos):
            if should_stop is not None and should_stop():
                raise KeyboardInterrupt
            if not zip_regular(info):
                continue
            row = {"type": "member", "member_index": index,
                   "member": info.filename, "size": info.file_size,
                   "compressed_size": info.compress_size, "crc32": f"{info.CRC:08x}",
                   "name_indicators": names(info.filename, info.file_size, minimum),
                   "encrypted": bool(info.flag_bits & 1)}
            if row["encrypted"]:
                yield {**row, "status": "ENCRYPTED_NOT_INSPECTED"}
                continue
            if (not row["name_indicators"] and info.file_size < minimum
                    and Path(info.filename).suffix.casefold() not in ARCHIVE_SUFFIXES):
                continue
            length = min(HEADER, info.file_size)
            if length > budget:
                yield {**row, "status": "PREFIX_BUDGET_EXHAUSTED"}
                continue
            budget -= length
            try:
                with archive.open(info, "r") as member:
                    prefix = member.read(length)
                if len(prefix) != length:
                    raise ValueError("short decompressed prefix")
                complete = len(prefix) == info.file_size
                if complete and zlib.crc32(prefix) != info.CRC:
                    raise zipfile.BadZipFile("member CRC mismatch")
                hits = inspect_header(prefix, info.file_size)
                yield {**row, "status": "PREFIX_INSPECTED",
                       "prefix_bytes": len(prefix),
                       "nested_zip_signature": prefix.startswith((b"PK\x03\x04", b"PK\x05\x06")),
                       "findings": [asdict(h) for h in hits],
                       "full_crc_verified": complete}
            except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
                yield {**row, "status": "PREFIX_ERROR", "error": str(exc)}


def optional_rows(path, kind, minimum):
    """Metadata only; backend errors never masquerade as an empty archive."""
    if kind == "RAR":
        import rarfile
        with rarfile.RarFile(path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_MEMBERS:
                raise ValueError("too many RAR members")
            for i, member in enumerate(infos):
                if not member.is_file():
                    continue
                size = member.file_size
                hits = names(member.filename, size, minimum)
                encrypted = member.needs_password()
                if hits or size >= minimum or encrypted:
                    yield {"type": "member", "member_index": i, "member": member.filename,
                           "size": size, "name_indicators": hits, "encrypted": encrypted,
                           "status": "METADATA_ONLY"}
    else:
        import py7zr
        with py7zr.SevenZipFile(path, "r") as archive:
            infos = archive.list()
            if len(infos) > MAX_MEMBERS:
                raise ValueError("too many 7z members")
            protected = archive.needs_password()
            for i, member in enumerate(infos):
                if member.is_directory or getattr(member, "is_symlink", False):
                    continue
                size = member.uncompressed
                if size is None:
                    size = 0
                hits = names(member.filename, size, minimum)
                if hits or size >= minimum or protected:
                    yield {"type": "member", "member_index": i, "member": member.filename,
                           "size": size, "name_indicators": hits,
                           "archive_password_protected": protected,
                           "status": "METADATA_ONLY"}


def scan(source, report, *, minimum, budget, optional, should_stop=None, progress=None):
    source, report = Path(source).resolve(), Path(report).resolve()
    if not (source.is_file() or source.is_dir()):
        raise ValueError("source must exist")
    if source == report or source in report.parents:
        raise ValueError("report must be outside source")
    archives = members = errors = limited = 0
    with report.open("x", encoding="utf-8") as out:
        def emit(row):
            out.write(json.dumps(row, ensure_ascii=True) + "\n")
        def walk_error(exc):
            nonlocal errors
            errors += 1
            emit({"type": "error", "error": str(exc)})
        def paths():
            if source.is_file():
                yield source
            else:
                for base, _, files in os.walk(source, followlinks=False, onerror=walk_error):
                    for name in files:
                        yield Path(base) / name
        emit({"type": "scan", "source": str(source), "schema_version": 1,
              "minimum_bytes": minimum, "prefix_budget_per_archive": budget,
              "optional_metadata_backends": optional})
        status = "complete"
        try:
            for path in paths():
                if should_stop is not None and should_stop():
                    raise KeyboardInterrupt
                try:
                    if path.is_symlink() or not path.is_file():
                        continue
                    if source.is_dir() and path.suffix.casefold() not in ARCHIVE_SUFFIXES and path.stat().st_size < minimum:
                        continue
                    kind = archive_kind(path)
                    if kind is None:
                        continue
                    archives += 1
                    context = {"archive": str(path), "format": kind}
                    if kind == "ZIP":
                        with path.open("rb") as stream:
                            for row in zip_rows(stream, minimum=minimum, budget=budget):
                                if should_stop is not None and should_stop():
                                    raise KeyboardInterrupt
                                members += 1
                                if progress is not None:
                                    progress({"items": archives, "hits": members, "errors": errors})
                                if row["status"] == "PREFIX_ERROR":
                                    errors += 1
                                elif row["status"] != "PREFIX_INSPECTED":
                                    limited += 1
                                emit({**context, **row})
                    elif optional:
                        for row in optional_rows(path, kind, minimum):
                            members += 1
                            limited += 1
                            emit({**context, **row})
                        emit({**context, "type": "archive_status", "status": "METADATA_ONLY"})
                        limited += 1
                    else:
                        emit({**context, "type": "archive_status", "status": "BACKEND_NOT_ENABLED"})
                        limited += 1
                except Exception as exc:
                    errors += 1
                    emit({"type": "error", "archive": str(path), "error": str(exc)})
        except KeyboardInterrupt:
            status = "interrupted"
        if status == "complete" and (errors or limited):
            status = "complete_with_limits"
        emit({"type": "summary", "status": status, "archives": archives,
              "member_rows": members, "errors": errors, "limited": limited})
    return 130 if status == "interrupted" else (1 if errors else 0)


def copy_exact(reader, output, length, *, require_eof=False, expected_crc=None, should_stop=None):
    """Exclusive output, streaming SHA256, cleanup on exceptions.

    A sudden process/power loss can leave an incomplete output; only a
    successful returned hash represents a completed export.
    """
    digest = hashlib.sha256()
    crc = 0
    output = Path(output)
    created = False
    try:
        with output.open("xb") as target:
            created = True
            remaining = length
            while remaining:
                if should_stop is not None and should_stop():
                    raise KeyboardInterrupt
                data = reader.read(min(BUFFER, remaining))
                if not data:
                    raise EOFError("source shorter than requested export")
                target.write(data)
                digest.update(data)
                if expected_crc is not None:
                    crc = zlib.crc32(data, crc)
                remaining -= len(data)
            if require_eof and reader.read(1):
                raise ValueError("member exceeds declared size")
            if expected_crc is not None and crc != expected_crc:
                raise zipfile.BadZipFile("member CRC mismatch")
            target.flush()
            os.fsync(target.fileno())
    except BaseException:
        if created:
            output.unlink(missing_ok=True)
        raise
    return digest.hexdigest()


def export_zip(source, index, output, *, max_bytes, expected=None, should_stop=None):
    source, output = Path(source).resolve(), Path(output).resolve()
    if index < 0 or max_bytes <= 0 or source == output:
        raise ValueError("invalid index, limit or output")
    with source.open("rb") as stream:
        zip_inventory_guard(stream)
        with zipfile.ZipFile(stream, "r") as archive:
            infos = archive.infolist()
            if index >= len(infos):
                raise ValueError("member index outside archive")
            info = infos[index]
            if expected is not None and (info.filename, info.file_size, f"{info.CRC:08x}") != expected:
                raise ValueError("ZIP member metadata changed since scan")
            if not zip_regular(info) or info.flag_bits & 1 or info.file_size > max_bytes:
                raise ValueError("member is not a supported unencrypted regular file within limit")
            with archive.open(info, "r") as member:
                sha = copy_exact(member, output, info.file_size, require_eof=True, expected_crc=info.CRC, should_stop=should_stop)
            return {"source": str(source), "member": info.filename, "member_index": index,
                    "output": str(output), "bytes": info.file_size, "sha256": sha,
                    "status": "ZIP_MEMBER_EXPORTED_CRC_CHECKED"}


def export_range(source, offset, length, output, *, max_bytes, should_stop=None):
    source, output = Path(source).resolve(), Path(output).resolve()
    if offset < 0 or not 0 < length <= max_bytes or source == output:
        raise ValueError("invalid export range or output")
    with source.open("rb") as stream:
        if offset + length > os.fstat(stream.fileno()).st_size:
            raise ValueError("range outside source")
        stream.seek(offset)
        sha = copy_exact(stream, output, length, should_stop=should_stop)
    return {"source": str(source), "offset": offset, "bytes": length,
            "output": str(output), "sha256": sha,
            "status": "CONTIGUOUS_RANGE_EXPORTED_NOT_IMAGE_CONFIRMED"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan")
    s.add_argument("source", type=Path)
    s.add_argument("--out", type=Path, required=True)
    s.add_argument("--min-mib", type=int, default=16)
    s.add_argument("--prefix-budget-mib", type=int, default=64)
    s.add_argument("--optional-metadata", action="store_true")
    for mode in ("export-zip", "export-range"):
        p = sub.add_parser(mode)
        p.add_argument("source", type=Path)
        p.add_argument("--out", type=Path, required=True)
        p.add_argument("--max-mib", type=int, required=True)
        if mode == "export-zip":
            p.add_argument("--member-index", type=int, required=True)
        else:
            p.add_argument("--offset", type=int, required=True)
            p.add_argument("--length", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            if args.min_mib < 1 or args.prefix_budget_mib < 1:
                parser.error("limits must be positive")
            return scan(args.source, args.out, minimum=args.min_mib*MIB,
                        budget=args.prefix_budget_mib*MIB, optional=args.optional_metadata)
        if args.command == "export-zip":
            result = export_zip(args.source, args.member_index, args.out, max_bytes=args.max_mib*MIB)
        else:
            result = export_range(args.source, args.offset, args.length, args.out, max_bytes=args.max_mib*MIB)
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except (OSError, EOFError, ValueError, RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

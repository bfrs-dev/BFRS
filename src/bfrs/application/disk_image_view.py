"""Disk-image GUI adapter: bounded result pages and cooperative workers."""
from __future__ import annotations

import json
from contextlib import closing
from pathlib import Path
import sqlite3

PAGE = 200


def read_page(path, offset=0, format_filter="", status_filter=""):
    """Read at most PAGE displayed rows. SQLite is always opened read-only."""
    path = Path(path).resolve(strict=True)
    if offset < 0:
        raise ValueError("negative page offset")
    rows = []
    if path.suffix.casefold() == ".sqlite":
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            meta = db.execute("SELECT identity, offset FROM scan WHERE id=1").fetchone()
            if meta is None:
                raise ValueError("missing scan metadata")
            ident = json.loads(meta[0])
            clauses, params = [], []
            if format_filter:
                clauses.append("json_extract(payload, '$.kind') = ?")
                params.append(format_filter)
            if status_filter:
                clauses.append("json_extract(payload, '$.status') = ?")
                params.append(status_filter)
            sql = "SELECT payload FROM findings"
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY id LIMIT ? OFFSET ?"
            for payload, in db.execute(sql, (*params, PAGE+1, offset)):
                rows.append(json.loads(payload))
        return {"rows": rows[:PAGE], "has_next": len(rows) > PAGE, "offset": offset,
                "identity": ident, "scanned_bytes": meta[1]}
    skipped = 0
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if row.get("type") not in {"finding", "member", "archive_status", "error", "mft_index", "mft_index_status", "mft_name_candidate", "file_association", "raw_candidate", "archive_member", "export", "queued", "duplicate", "limit"}:
                continue
            # Keep archive provenance and per-format evidence distinct.
            variants = [row]
            if row.get("type") in ("member", "archive_member") and row.get("findings"):
                variants = [{**row, "kind": hit["kind"], "image_status": hit["status"],
                             "member_offset": hit["offset"]} for hit in row["findings"]]
            for item in variants:
                kind = item.get("kind", item.get("format", item.get("type", "")))
                if format_filter and kind != format_filter:
                    continue
                if status_filter and status_filter not in (item.get("status", ""), item.get("image_status", ""), item.get("extent_trust", "")):
                    continue
                if skipped < offset:
                    skipped += 1
                    continue
                rows.append(item)
                if len(rows) > PAGE:
                    break
            if len(rows) > PAGE:
                break
    return {"rows": rows[:PAGE], "has_next": len(rows) > PAGE, "offset": offset}


def export_checkpoint_row(database, row, output, max_bytes):
    from bfrs.tools.disk_image_checkpoint import identity, distinct_paths
    from bfrs.tools.disk_image_archives import export_range
    database = Path(database).resolve(strict=True)
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        meta = db.execute("SELECT identity FROM scan WHERE id=1").fetchone()
    if meta is None:
        raise ValueError("missing scan metadata")
    expected = json.loads(meta[0])
    source = Path(expected["path"])
    if identity(source, expected["validate"]) != expected:
        raise ValueError("source changed since scanning")
    if row.get("source") != str(source) or row.get("status") != "METADATA_VALIDATED":
        raise ValueError("only metadata-validated non-host candidates may be exported here")
    if row.get("kind") not in {"MBR", "FAT12", "FAT16", "FAT32", "NTFS", "exFAT"}:
        raise ValueError("unsupported contiguous range type")
    distinct_paths(database, source, output)
    return export_range(source, row["offset"], row["declared_bytes"], output,
                        max_bytes=max_bytes)


def export_archive_row(report, row, output, max_bytes):
    from bfrs.tools.disk_image_checkpoint import distinct_paths
    from bfrs.tools.disk_image_archives import export_zip
    if (row.get("type") != "member" or row.get("format") != "ZIP"
            or row.get("status") != "PREFIX_INSPECTED" or not row.get("findings")
            or row.get("encrypted")):
        raise ValueError("only inspected ZIP image candidates may be exported here")
    source = Path(row["archive"]).resolve(strict=True)
    distinct_paths(report, source, output)
    return export_zip(source, row["member_index"], output, max_bytes=max_bytes,
                      expected=(row["member"], row["size"], row["crc32"]))

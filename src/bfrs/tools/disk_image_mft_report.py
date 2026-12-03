"""Correlate saved raw disk-image findings with NTFS records, read-only.

The raw checkpoint is a snapshot of committed blocks, not modified here.
A separate report preserves name-only evidence and every overlapping owner.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3

from bfrs.tools.disk_image_checkpoint import identity, distinct_paths
from bfrs.tools.disk_image_validation import discover_host
from bfrs.tools.disk_image_mft import build_owner_index


def correlate(checkpoint, output, *, should_stop=None, progress=None):
    checkpoint = Path(checkpoint).resolve(strict=True)
    output = Path(output).resolve()
    distinct_paths(checkpoint, output)
    with closing(sqlite3.connect(checkpoint.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        meta = db.execute("SELECT identity, offset FROM scan WHERE id=1").fetchone()
        if meta is None:
            raise ValueError("missing disk image checkpoint metadata")
        expected, scanned = json.loads(meta[0]), meta[1]
        source = Path(expected["path"]).resolve(strict=True)
        distinct_paths(checkpoint, source, output)
        if identity(source, expected["validate"]) != expected:
            raise ValueError("source changed since raw scan")
        if not 0 <= scanned <= expected["size"]:
            raise ValueError("invalid checkpoint scan position")
        # Capture a stable snapshot and release the reader transaction before
        # expensive MFT work. A concurrent raw scan may append later blocks.
        last_id = db.execute("SELECT coalesce(max(id), 0) FROM findings").fetchone()[0]
        db.rollback()

        counts = {"mft_volumes": 0, "mft_names": 0, "associations": 0,
                  "raw_reviewed": 0, "unassociated": 0, "incomplete_volumes": 0,
                  "unique_candidate_offsets": 0, "retained_extents": 0}

        def check_stop():
            if should_stop is not None and should_stop():
                raise KeyboardInterrupt

        with output.open("x", encoding="utf-8") as report:
            def emit(row):
                report.write(json.dumps(row, ensure_ascii=True) + "\n")
                kind = row.get("type")
                if kind == "mft_index":
                    counts["mft_volumes"] += 1
                    counts["incomplete_volumes"] += bool(row.get("incomplete"))
                elif kind == "mft_name_candidate":
                    counts["mft_names"] += 1
                elif kind == "file_association":
                    counts["associations"] += 1

            emit({"type": "scan", "schema_version": 1, "mode": "mft_correlation",
                  "source": str(source), "checkpoint": str(checkpoint),
                  "raw_scanned_bytes": scanned, "source_size": expected["size"],
                  "host_discovery_policy": "primary_gpt_crc_checked_all_partitions_in_bounds",
                  "raw_snapshot_last_id": last_id,
                  "raw_snapshot_complete": scanned == expected["size"]})
            status = "complete"
            try:
                check_stop()
                with source.open("rb") as stream:
                    host = discover_host(stream, expected["size"], allow_missing_gpt_backup=True)
                offsets = set()
                for payload, in db.execute("SELECT payload FROM findings WHERE id <= ? ORDER BY id", (last_id,)):
                    check_stop()
                    hit = json.loads(payload)
                    if hit.get("type") != "finding":
                        continue
                    offset = hit.get("offset")
                    if not isinstance(offset, int) or not 0 <= offset < scanned:
                        raise ValueError("finding outside checkpoint snapshot")
                    if hit.get("status") != "HOST_FILESYSTEM" and host.get(offset) != hit.get("kind"):
                        offsets.add(offset)
                counts["unique_candidate_offsets"] = len(offsets)
                owners = build_owner_index(source, host, emit,
                                           should_stop=should_stop, progress=progress,
                                           candidate_offsets=offsets)
                del offsets
                counts["retained_extents"] = len(owners.ranges)
                if counts["mft_volumes"] == 0:
                    emit({"type": "mft_index_status", "kind": "MFT", "status": "NO_HOST_NTFS"})
                    status = "complete_with_limits"
                for payload, in db.execute("SELECT payload FROM findings WHERE id <= ? ORDER BY id", (last_id,)):
                    check_stop()
                    hit = json.loads(payload)
                    if hit.get("type") != "finding":
                        continue
                    offset = hit.get("offset")
                    if not isinstance(offset, int) or not 0 <= offset < scanned:
                        raise ValueError("finding outside checkpoint snapshot")
                    if hit.get("status") == "HOST_FILESYSTEM" or host.get(offset) == hit.get("kind"):
                        continue
                    counts["raw_reviewed"] += 1
                    found = False
                    for owner in owners.lookup(offset):
                        check_stop()
                        found = True
                        emit({**owner, "type": "file_association", "source": str(source),
                              "kind": hit["kind"], "offset": offset,
                              "status": "MFT_ASSOCIATION",
                              "image_status": hit["status"],
                              "declared_bytes": hit.get("declared_bytes")})
                    if not found:
                        counts["unassociated"] += 1
                    if progress is not None and counts["raw_reviewed"] % 128 == 0:
                        progress({"phase": "correlation", "items": counts["raw_reviewed"],
                                  "hits": counts["associations"], "errors": 0})
                if identity(source, expected["validate"]) != expected:
                    raise ValueError("source changed during MFT correlation; report not trustworthy")
                if scanned != expected["size"] or counts["incomplete_volumes"]:
                    status = "complete_with_limits"
            except KeyboardInterrupt:
                status = "interrupted"
            except Exception as exc:
                status = "failed"
                emit({"type": "error", "status": "FAILED", "error": str(exc)})
            emit({"type": "summary", "status": status, **counts})
    return 130 if status == "interrupted" else 1 if status != "complete" else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkpoint", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    return correlate(args.checkpoint, args.out)


if __name__ == "__main__":
    raise SystemExit(main())

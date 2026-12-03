"""Independent, resumable raw-image scan journal. Does not alter wallet checkpoints."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

BLOCK = 16 * 1024 * 1024
SCHEMA = 1
DETECTOR_REVISION = 1  # Increment whenever raw detection or validation semantics change.


def identity(source, validate):
    p = Path(source).resolve(strict=True)
    before = p.stat()
    if not p.is_file():
        raise ValueError("source must be a regular file")
    with p.open("rb") as f:
        prefix = f.read(65536)
        f.seek(max(0, before.st_size - 65536))
        suffix = f.read(65536)
    after = p.stat()
    if (before.st_size, before.st_mtime_ns, before.st_ino, before.st_dev) != (
            after.st_size, after.st_mtime_ns, after.st_ino, after.st_dev):
        raise ValueError("source changed while identifying it")
    return {"path": str(p), "size": before.st_size, "mtime_ns": before.st_mtime_ns,
            "inode": before.st_ino, "device": before.st_dev,
            "sample_sha256": hashlib.sha256(prefix + suffix).hexdigest(),
            "validate": bool(validate), "block": BLOCK, "schema": SCHEMA,
            "detector_revision": DETECTOR_REVISION}


class Journal:
    def __init__(self, path, source_identity):
        self.identity = source_identity
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("BEGIN IMMEDIATE")
            tables = {r[0] for r in self.db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if not tables:
                self.db.execute("CREATE TABLE scan (id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, offset INTEGER NOT NULL)")
                self.db.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
                self.db.execute("INSERT INTO scan VALUES (1, ?, 0)", (json.dumps(source_identity, sort_keys=True),))
            elif tables != {"scan", "findings"}:
                raise ValueError("not a disk-image checkpoint")
            row = self.db.execute("SELECT identity, offset FROM scan WHERE id=1").fetchone()
            if row is None or json.loads(row[0]) != source_identity:
                raise ValueError("checkpoint identity mismatch")
            if not 0 <= row[1] <= source_identity["size"] or (row[1] != source_identity["size"] and row[1] % BLOCK):
                raise ValueError("invalid checkpoint offset")
            self.db.commit()
        except BaseException:
            self.db.close()
            raise

    @property
    def offset(self):
        return self.db.execute("SELECT offset FROM scan WHERE id=1").fetchone()[0]

    def append(self, start, end, rows):
        if start < 0 or start % BLOCK or not start < end == min(start + BLOCK, self.identity["size"]):
            raise ValueError("invalid block boundary")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self.offset != start:
                raise ValueError("checkpoint advanced by another writer")
            self.db.executemany("INSERT INTO findings(payload) VALUES (?)",
                                ((json.dumps(row, ensure_ascii=True),) for row in rows))
            self.db.execute("UPDATE scan SET offset=? WHERE id=1", (end,))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def export(self, out):
        if self.offset != self.identity["size"]:
            raise ValueError("scan is incomplete")
        with Path(out).open("x", encoding="utf-8") as f:
            f.write(json.dumps({"type": "scan", **self.identity}) + "\n")
            count = 0
            for payload, in self.db.execute("SELECT payload FROM findings ORDER BY id"):
                f.write(payload + "\n")
                count += 1
            f.write(json.dumps({"type": "summary", "status": "complete", "hits": count,
                                "raw_bytes": self.offset}) + "\n")

    def close(self):
        self.db.close()


def distinct_paths(*paths):
    p = [Path(x).resolve() for x in paths if x is not None]
    for i, a in enumerate(p):
        for b in p[i+1:]:
            if a == b or (a.exists() and b.exists() and a.samefile(b)):
                raise ValueError("source, checkpoint and report must be different files")


def main(argv=None, *, should_stop=None, progress=None):
    from bfrs.tools.disk_image_finder import scan_aligned_block
    from bfrs.tools.disk_image_validation import discover_host, validate_candidate
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--checkpoint", required=True, type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--validate", action="store_true")
    args = parser.parse_args(argv)
    journal = None
    try:
        distinct_paths(args.source, args.checkpoint, args.out)
        if args.out is not None and args.out.exists():
            raise ValueError("report already exists; choose a new path")
        ident = identity(args.source, args.validate)
        journal = Journal(args.checkpoint, ident)
        total = ident["size"]
        with args.source.open("rb") as stream, args.source.open("rb") as secondary:
            host = discover_host(secondary, total) if args.validate else {}
            pos = journal.offset
            stream.seek(pos)
            print(f"Starting at {pos:,} / {total:,}", flush=True)
            if progress is not None:
                progress({"scanned_bytes": pos, "total_bytes": total})
            while pos < total:
                if should_stop is not None and should_stop():
                    raise KeyboardInterrupt
                length = min(BLOCK, total - pos)
                data = stream.read(length)
                if len(data) != length:
                    raise OSError("short source read")
                def rows():
                    for hit in scan_aligned_block(data, pos, total):
                        if args.validate:
                            hit = validate_candidate(secondary, total, hit, host)
                        yield {"type": "finding", "source": ident["path"], **asdict(hit)}
                journal.append(pos, pos + length, rows())
                pos += length
                if progress is not None:
                    progress({"scanned_bytes": pos, "total_bytes": total})
                if pos % (BLOCK * 16) == 0 or pos == total:
                    print(f"{pos:,} / {total:,} ({100 * pos / total:.1f}%)", flush=True)
        if identity(args.source, args.validate) != ident:
            raise ValueError("source changed during scan; checkpoint must not be trusted")
        if args.out is not None:
            journal.export(args.out)
        print("Scan complete", flush=True)
        return 0
    except KeyboardInterrupt:
        print("Interrupted; committed blocks are retained", file=sys.stderr)
        return 130
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    finally:
        if journal is not None:
            journal.close()


if __name__ == "__main__":
    raise SystemExit(main())

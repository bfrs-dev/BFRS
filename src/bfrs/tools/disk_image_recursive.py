"""Bounded recursive disk-image candidate queue (experimental).

Roots are explicit local files. ZIP members can be exported automatically
after a positive prefix indicator; raw contiguous carving is opt-in and
never certifies a complete image. No recursive filesystem reconstruction.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

from bfrs.tools.disk_image_archives import (
    MIB, archive_kind, export_range, export_zip, zip_rows,
)
from bfrs.tools.disk_image_finder import scan_aligned_block
from bfrs.tools.disk_image_validation import discover_host, validate_candidate

BLOCK = 16 * MIB
RAW_KINDS = {"MBR", "FAT12", "FAT16", "FAT32", "NTFS", "exFAT"}


@dataclass(frozen=True)
class Limits:
    depth: int = 2
    nodes: int = 32
    export_bytes: int = 8 * 1024 * MIB
    scan_bytes: int = 512 * 1024 * MIB
    prefix_bytes: int = 64 * MIB
    member_minimum: int = MIB

    def __post_init__(self):
        if not 0 <= self.depth <= 8 or not 1 <= self.nodes <= 1024:
            raise ValueError("depth must be 0..8; nodes must be 1..1024")
        if min(self.export_bytes, self.scan_bytes, self.prefix_bytes, self.member_minimum) <= 0:
            raise ValueError("byte limits must be positive")


def sha256_file(path, *, should_stop=None, progress=None):
    digest = hashlib.sha256()
    processed = 0
    with Path(path).open("rb") as stream:
        while data := stream.read(BLOCK):
            if should_stop is not None and should_stop():
                raise KeyboardInterrupt
            digest.update(data)
            processed += len(data)
            if progress is not None:
                progress(processed)
    return digest.hexdigest()


class RecursiveScan:
    def __init__(self, workdir, limits, emit, *, carve_raw=False, wallet_scan=False, should_stop=None, progress=None):
        self.workdir = Path(workdir)
        self.limits = limits
        self.emit = emit
        self.carve_raw = carve_raw
        self.wallet_scan = wallet_scan
        self.should_stop = should_stop
        self.progress = progress
        self.queue = deque()
        self.seen = {}
        self.nodes = self.exported = self.scanned = self.hashed = self.errors = self.limited = 0

    def check_stop(self):
        if self.should_stop is not None and self.should_stop():
            raise KeyboardInterrupt

    def update(self, phase, **values):
        self.check_stop()
        if self.progress is not None:
            self.progress({"phase": phase, "items": self.nodes, "hits": len(self.seen), "errors": self.errors, **values})

    def limit(self, reason, **metadata):
        self.limited += 1
        self.emit({"type": "limit", "reason": reason, **metadata})

    def add(self, path, depth, parent, provenance, *, known_hash=None):
        self.check_stop()
        path = Path(path).resolve(strict=True)
        if self.nodes >= self.limits.nodes:
            self.limit("node_count", parent=parent, provenance=provenance)
            return
        size = path.stat().st_size
        if known_hash is None:
            if size > self.limits.scan_bytes - self.hashed:
                self.limit("root_hash_bytes", parent=parent, path=str(path))
                return
            self.hashed += size
            sha = sha256_file(path, should_stop=self.should_stop,
                              progress=lambda pos: self.update("hash", scanned_bytes=pos, total_bytes=size))
        else:
            sha = known_hash
        if sha in self.seen:
            self.emit({"type": "duplicate", "same_as": self.seen[sha],
                       "sha256": sha, "path": str(path), "parent": parent,
                       "depth": depth, "provenance": provenance})
            return
        self.nodes += 1
        node = {"node": self.nodes, "path": str(path), "size": size,
                "sha256": sha, "parent": parent, "depth": depth,
                "provenance": provenance}
        self.seen[sha] = self.nodes
        self.queue.append(node)
        self.emit({"type": "queued", **node})

    def recover(self, node, length, provenance, export):
        self.check_stop()
        parent = node["node"]
        if node["depth"] >= self.limits.depth:
            self.limit("depth", parent=parent, provenance=provenance)
            return
        if self.nodes >= self.limits.nodes:
            self.limit("node_count", parent=parent, provenance=provenance)
            return
        remaining = self.limits.export_bytes - self.exported
        if not 0 < length <= remaining:
            self.limit("export_bytes", parent=parent, bytes=length, provenance=provenance)
            return
        # Account for every attempted write, including duplicates and failed
        # exports. A failure cannot cause repeated unlimited decompression.
        self.exported += length
        number = self.exported
        output = self.workdir / f"child-{parent:04d}-{number:016d}.bin"
        try:
            result = export(output, remaining)
            self.emit({"type": "export", "parent": parent, "provenance": provenance, **result})
            self.add(output, node["depth"] + 1, parent, provenance,
                     known_hash=result["sha256"])
        except (OSError, ValueError, RuntimeError, EOFError, NotImplementedError, zipfile.BadZipFile) as exc:
            self.errors += 1
            self.emit({"type": "error", "parent": parent, "provenance": provenance,
                       "error": str(exc)})

    def scan_zip(self, node, path):
        with path.open("rb") as stream:
            for row in zip_rows(stream, minimum=self.limits.member_minimum,
                                budget=self.limits.prefix_bytes, should_stop=self.should_stop):
                self.update("archive")
                self.emit({**row, "type": "archive_member", "node": node["node"]})
                if row["status"] == "PREFIX_ERROR":
                    self.errors += 1
                    continue
                if row["status"] != "PREFIX_INSPECTED":
                    self.limit(row["status"], parent=node["node"], member=row["member"])
                    continue
                if not row.get("findings") and not row.get("nested_zip_signature"):
                    continue
                index = row["member_index"]
                provenance = {"kind": "zip_member", "member": row["member"],
                              "member_index": index, "crc32": row["crc32"]}
                self.recover(node, row["size"], provenance,
                             lambda out, cap: export_zip(path, index, out, max_bytes=cap,
                                expected=(row["member"], row["size"], row["crc32"]), should_stop=self.should_stop))

    def scan_raw(self, node, path):
        total = node["size"]
        # Exclude overlapping automatic range exports within a single source.
        # Findings themselves are never suppressed.
        carved_until = 0
        with path.open("rb") as stream, path.open("rb") as secondary:
            host = discover_host(secondary, total)
            base = 0
            while base < total:
                self.check_stop()
                data = stream.read(min(BLOCK, total - base))
                if len(data) != min(BLOCK, total - base):
                    raise OSError("short source read")
                for hit in scan_aligned_block(data, base, total):
                    self.check_stop()
                    candidate = validate_candidate(secondary, total, hit, host)
                    self.emit({"type": "raw_candidate", "node": node["node"], **asdict(candidate)})
                    if (not self.carve_raw or candidate.status != "METADATA_VALIDATED"
                            or candidate.kind not in RAW_KINDS or candidate.offset == 0
                            or candidate.offset < carved_until or not candidate.declared_bytes
                            or candidate.offset + candidate.declared_bytes > total):
                        continue
                    length, start = candidate.declared_bytes, candidate.offset
                    provenance = {"kind": "contiguous_range_unconfirmed", "offset": start,
                                  "length": length, "format": candidate.kind}
                    previous = self.exported
                    self.recover(node, length, provenance,
                                 lambda out, cap: export_range(path, start, length, out, max_bytes=cap, should_stop=self.should_stop))
                    if self.exported != previous:
                        carved_until = start + length
                base += len(data)
                self.update("raw", scanned_bytes=base, total_bytes=total, node=node["node"])

    def run_wallet_scan(self, node, path):
        # Only explicit opt-in. The normal BFRS pipeline performs its own
        # secondary reads; recursive byte limits are not its total I/O limit.
        out = self.workdir / f"wallet-{node['node']:04d}.json"
        args = [sys.executable, "-m", "bfrs.cli", "--input", str(path),
                "--output", str(out), "--targets", "all", "--skip-mnemonic"]
        code = subprocess.run(args, check=False).returncode
        self.emit({"type": "wallet_scan", "node": node["node"], "returncode": code,
                   "report": str(out) if out.is_file() else None})
        if code:
            self.errors += 1

    def run(self, roots):
        for root in roots:
            self.add(root, 0, None, {"kind": "explicit_root"})
        while self.queue:
            self.check_stop()
            node = self.queue.popleft()
            path = Path(node["path"])
            if node["size"] > self.limits.scan_bytes - self.scanned:
                self.limit("scan_bytes", parent=node["parent"], node=node["node"])
                continue
            self.scanned += node["size"]
            self.emit({"type": "started", "node": node["node"]})
            try:
                if path.stat().st_size != node["size"]:
                    raise ValueError("source size changed after queuing")
                kind = archive_kind(path)
                if kind == "ZIP":
                    self.scan_zip(node, path)
                elif kind in {"RAR", "7Z"}:
                    self.limit("archive_backend_not_recursive", node=node["node"], format=kind)
                else:
                    self.scan_raw(node, path)
                    if self.wallet_scan:
                        self.run_wallet_scan(node, path)
                self.emit({"type": "finished", "node": node["node"]})
            except Exception as exc:
                self.errors += 1
                self.emit({"type": "error", "node": node["node"], "error": str(exc)})
        return {"type": "summary", "status": "complete_with_limits" if self.errors or self.limited else "complete",
                "nodes": self.nodes, "charged_export_bytes": self.exported,
                "charged_scan_bytes": self.scanned, "root_hash_bytes": self.hashed,
                "errors": self.errors, "limits": self.limited}


def main(argv=None, *, should_stop=None, progress=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", nargs="+", type=Path)
    parser.add_argument("--workdir", required=True, type=Path, help="new, nonexistent output directory")
    parser.add_argument("--max-depth", type=int, default=2)
    parser.add_argument("--max-nodes", type=int, default=32)
    parser.add_argument("--max-export-mib", type=int, default=8192)
    parser.add_argument("--max-scan-mib", type=int, default=512*1024)
    parser.add_argument("--carve-raw", action="store_true")
    parser.add_argument("--wallet-scan", action="store_true")
    args = parser.parse_args(argv)
    try:
        roots = [p.resolve(strict=True) for p in args.sources]
        if not all(p.is_file() for p in roots):
            raise ValueError("all roots must be regular files")
        limits = Limits(depth=args.max_depth, nodes=args.max_nodes,
                        export_bytes=args.max_export_mib*MIB, scan_bytes=args.max_scan_mib*MIB)
        work = args.workdir.resolve()
        work.mkdir(parents=False, exist_ok=False)
        report = work / "recursive.jsonl"
        with report.open("x", encoding="utf-8") as stream:
            def emit(row):
                stream.write(json.dumps(row, ensure_ascii=True) + "\n")
                stream.flush()
            emit({"type": "scan", "schema_version": 1, "limits": asdict(limits),
                  "carve_raw": args.carve_raw, "wallet_scan": args.wallet_scan})
            runner = RecursiveScan(work, limits, emit, carve_raw=args.carve_raw,
                                   wallet_scan=args.wallet_scan, should_stop=should_stop, progress=progress)
            try:
                summary = runner.run(roots)
            except KeyboardInterrupt:
                emit({"type": "summary", "status": "interrupted"})
                return 130
            emit(summary)
        print(json.dumps(summary, ensure_ascii=True))
        return 1 if summary["errors"] else 0
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

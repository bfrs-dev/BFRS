# Recursive Disk Image Finder (experimental)

Run the recursive queue on explicitly selected local files or ZIP archives:

```powershell
py -m bfrs.tools.disk_image_recursive "D:\backup.zip" --workdir "D:\BFRS-recursive-01"
```

The output directory must not already exist. The JSONL event journal records
node IDs, parents, archive member indexes, physical ranges, SHA256 hashes,
candidate status, duplicate relationships, errors and limits. Duplicate content
is not scanned twice within the run; duplicate exported files are retained and
charged to the export budget.

Default limits: depth 2 (root depth 0), 32 unique nodes, 8192 MiB attempted
exports and 524288 MiB queued source scans. The root SHA256 read pass is
separately bounded by the scan-byte setting. ZIP prefix reads are limited to
64 MiB per archive, at most 64 KiB per eligible member. These limits are not
a cap on every physical I/O, CPU time, memory use or wallet scanner reads.

```powershell
py -m bfrs.tools.disk_image_recursive "E:\vaio.img" --workdir "D:\BFRS-recursive-02" --max-depth 2 --max-export-mib 8192
```

Raw mode lists sector-aligned candidates with host classification and secondary
metadata checks. It does not automatically carve raw candidates unless
`--carve-raw` is specified. When enabled it exports only bounded,
metadata-validated, non-host contiguous ranges, avoiding overlapping automatic
exports in one parent. This is a hypothesis, not proof of intact content.
ZIP extraction is limited to positive prefix indicators, including nested ZIP
signatures, and checks full CRC. Name-only hits are retained for review.

Optional `--wallet-scan` invokes the installed BFRS CLI on each nonarchive
node, including the root, with existing wallet targets and mnemonic scanning
disabled. Wallet report files are stored in the work directory. This is not
a unified pass; it adds I/O and does not decrypt or mount virtual disk
containers. No wallet scan runs by default.

Keep sources unchanged. The SHA256 is for deduplication and provenance, not a
continuous integrity guarantee. No persistent queue checkpoint or automatic
resume is implemented; interrupted runs retain files and the partial journal.
RAR/7z recursion, filesystem member extraction using MFT, fragmented-image
reassembly, unaligned signatures, small disguised ZIP members below the threshold
and GUI integration remain unsupported.

Run the new tests alongside the rest of the disk-image suite:

```powershell
py -m pytest -q tests/test_disk_image_recursive.py tests/test_disk_image_archives.py tests/test_disk_image_checkpoint.py tests/test_disk_image_validation.py tests/test_disk_image_detector.py
```

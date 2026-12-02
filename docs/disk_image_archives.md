# Disk Image Finder: archives and export (experimental)

The separate command uses existing disk-image name and prefix detectors. It does
not change wallet scanning, GUI jobs, or Unified Scan checkpoint identities.

## Scan a directory or an individual archive

```powershell
py -m bfrs.tools.disk_image_archives scan "D:\Recovered" --out "D:\archive_images.jsonl" --min-mib 16
```

ZIP and ZIP-based document formats are inspected using Python's standard library.
Archive signatures are checked for recognized extensions and files at least the
minimum size (or the explicitly selected single file). The scan checks up to
64 KiB of uncompressed prefix per eligible member, with a default total prefix
budget of 64 MiB per archive. It does not open archives nested inside members,
check member footers, or scan every uncompressed byte. Encrypted members are
reported without decoding. Small misnamed archives and small misnamed members
below the configured threshold may be missed. Split ZIP and invalid or oversized
central directories are rejected; the limits use CPython's private ZIP EOCD
reader and need regression tests across Python versions.

RAR and 7z can be listed with optional third-party Python packages:

```powershell
py -m pip install rarfile py7zr
py -m bfrs.tools.disk_image_archives scan "D:\Recovered" --out "D:\archive_metadata.jsonl" --optional-metadata
```

These backends are metadata-only, not bounded member-decompression engines.
Enable only for trusted local archives; their own header parsing resource use
is not controlled by the ZIP prefix budget. Missing dependencies, encrypted
headers, and unsupported archive structures produce explicit errors/limitations.
RAR and 7z extraction and signature scanning are not implemented yet.

## Explicit export

Use the zero-based member index in a JSONL row from the same unchanged ZIP.
Choose the output path yourself; archive member paths are never used as disk
paths. Only regular, unencrypted members can be exported. The limit is mandatory.

```powershell
py -m bfrs.tools.disk_image_archives export-zip "D:\backup.zip" --member-index 3 --out "D:\pendrive.img" --max-mib 8192
```

The export streams bytes, checks CRC32, calculates SHA256 and refuses to replace
an existing output. CRC does not certify that the exported content is a disk image.
The numeric index in this example is illustrative.

For a contiguous raw range, explicitly specify the physical byte offset and
length after reviewing the candidate:

```powershell
py -m bfrs.tools.disk_image_archives export-range "D:\disk.img" --offset 1048576 --length 67108864 --out "D:\candidate.img" --max-mib 64
```

The example range is illustrative, not a validated image. Fragmented image
reconstruction, NTFS logical extent export, recursive scans, encrypted archive
decompression and GUI integration are separate future tasks. Sources are opened
read-only. Keep sources unchanged while scanning/exporting. Exports are deleted
on handled errors; an abrupt process or power failure may leave partial output.
Only a successful returned hash represents a completed export.

## Tests

```powershell
py -m pytest -q tests/test_disk_image_archives.py tests/test_disk_image_validation.py tests/test_disk_image_checkpoint.py tests/test_disk_image_detector.py
```

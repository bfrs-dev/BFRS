import json
import sqlite3

from bfrs.application.disk_image_view import PAGE, read_page


def test_read_checkpoint_page_and_filter(tmp_path):
    p = tmp_path / "report.sqlite"
    with sqlite3.connect(p) as db:
        db.execute("CREATE TABLE scan (id INTEGER, identity TEXT, offset INTEGER)")
        db.execute("INSERT INTO scan VALUES (1, ?, 512)", (json.dumps({"size": 1024}),))
        db.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, payload TEXT)")
        db.executemany("INSERT INTO findings(payload) VALUES (?)", [
            (json.dumps({"kind": "FAT32", "status": "METADATA_VALIDATED", "offset": i}),)
            for i in range(PAGE + 1)
        ])
        db.execute("INSERT INTO findings(payload) VALUES (?)", (
            json.dumps({"kind": "NTFS", "status": "HOST_FILESYSTEM"}),))
    original = p.read_bytes()
    first = read_page(p, format_filter="FAT32")
    assert len(first["rows"]) == PAGE
    assert first["has_next"] is True
    second = read_page(p, PAGE, "FAT32")
    assert len(second["rows"]) == 1
    assert second["has_next"] is False
    assert second["scanned_bytes"] == 512
    assert len(read_page(p, status_filter="HOST_FILESYSTEM")["rows"]) == 1
    assert p.read_bytes() == original


def test_jsonl_filters_inner_image_format(tmp_path):
    p = tmp_path / "archive.jsonl"
    row = {"type": "member", "format": "ZIP", "status": "PREFIX_INSPECTED",
           "member": "disk.bin", "member_index": 3,
           "findings": [{"kind": "FAT32", "status": "STRUCTURE_VALID", "offset": 0},
                        {"kind": "MBR", "status": "STRUCTURE_VALID", "offset": 512}]}
    p.write_text(json.dumps({"type": "scan"}) + "\n" + json.dumps(row) + "\n")
    result = read_page(p, format_filter="FAT32", status_filter="STRUCTURE_VALID")
    hit, = result["rows"]
    assert hit["kind"] == "FAT32"
    assert hit["member_index"] == 3
    assert hit["format"] == "ZIP"
    assert hit["status"] == "PREFIX_INSPECTED"
    assert hit["image_status"] == "STRUCTURE_VALID"


def test_jsonl_paging(tmp_path):
    p = tmp_path / "folder.jsonl"
    p.write_text("\n".join(json.dumps({"type": "finding", "kind": "QCOW", "offset": i})
                           for i in range(PAGE + 2)))
    assert read_page(p)["has_next"]
    second = read_page(p, PAGE)
    assert [r["offset"] for r in second["rows"]] == [PAGE, PAGE + 1]
    assert not second["has_next"]


def test_missing_checkpoint_not_created(tmp_path):
    import pytest
    p = tmp_path / "missing.sqlite"
    with pytest.raises(FileNotFoundError):
        read_page(p)
    assert not p.exists()


def test_export_rejects_host_and_changed_source(tmp_path):
    import pytest
    from bfrs.tools.disk_image_checkpoint import identity
    from bfrs.application.disk_image_view import export_checkpoint_row
    source = tmp_path / "source.img"
    source.write_bytes(bytes(1024))
    p = tmp_path / "report.sqlite"
    with sqlite3.connect(p) as db:
        db.execute("CREATE TABLE scan (id INTEGER, identity TEXT)")
        db.execute("INSERT INTO scan VALUES (1, ?)", (json.dumps(identity(source, True)),))
    output = tmp_path / "out.img"
    row = {"source": str(source.resolve()), "status": "HOST_FILESYSTEM", "kind": "FAT32",
           "offset": 0, "declared_bytes": 512}
    with pytest.raises(ValueError):
        export_checkpoint_row(p, row, output, 512)
    source.write_bytes(b"x" + bytes(1023))
    row["status"] = "METADATA_VALIDATED"
    with pytest.raises(ValueError, match="source changed"):
        export_checkpoint_row(p, row, output, 512)
    assert not output.exists()

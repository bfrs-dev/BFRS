import hashlib
import io
import json
import stat
import zipfile

import pytest

from bfrs.tools.disk_image_archives import (
    MIB, copy_exact, export_range, export_zip, scan, zip_inventory_guard, zip_rows,
)


def make_zip(path, entries):
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)


def qcow():
    return b"QFI\xfb\x00\x00\x00\x02" + bytes(504)


def test_wrong_extension_detected(tmp_path):
    p = tmp_path / "source.zip"
    make_zip(p, [("photo.jpg", qcow()), ("pendrive.img", b"no signature")])
    with p.open("rb") as f:
        rows = list(zip_rows(f, minimum=1))
    assert rows[0]["findings"][0]["kind"] == "QCOW"
    assert rows[0]["full_crc_verified"] is True
    assert rows[1]["name_indicators"] == ["IMAGE_NAME"]


def test_prefix_budget(tmp_path):
    p = tmp_path / "source.zip"
    make_zip(p, [("a.img", qcow()), ("b.img", qcow())])
    with p.open("rb") as f:
        rows = list(zip_rows(f, budget=512))
    assert [r["status"] for r in rows] == ["PREFIX_INSPECTED", "PREFIX_BUDGET_EXHAUSTED"]


def test_large_member_prefix_not_complete(tmp_path):
    p = tmp_path / "source.zip"
    make_zip(p, [("a.img", qcow() + bytes(MIB))])
    with p.open("rb") as f:
        row, = zip_rows(f)
    assert row["prefix_bytes"] == 65536
    assert row["full_crc_verified"] is False


def test_export_by_index_does_not_use_member_path(tmp_path):
    p = tmp_path / "source.zip"
    payload = qcow()
    make_zip(p, [("../../outside.img", payload)])
    original = hashlib.sha256(p.read_bytes()).hexdigest()
    out = tmp_path / "export.img"
    result = export_zip(p, 0, out, max_bytes=MIB)
    assert out.read_bytes() == payload
    assert result["sha256"] == hashlib.sha256(payload).hexdigest()
    assert hashlib.sha256(p.read_bytes()).hexdigest() == original
    with pytest.raises(FileExistsError):
        export_zip(p, 0, out, max_bytes=MIB)
    assert out.read_bytes() == payload


def test_symlink_rejected(tmp_path):
    p = tmp_path / "source.zip"
    link = zipfile.ZipInfo("link.img")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(p, "w") as z:
        z.writestr(link, "../../secret")
    with p.open("rb") as f:
        assert list(zip_rows(f)) == []
    with pytest.raises(ValueError):
        export_zip(p, 0, tmp_path / "output.img", max_bytes=MIB)


def test_export_limit_and_range(tmp_path):
    p = tmp_path / "raw.img"
    p.write_bytes(b"0123456789")
    out = tmp_path / "out.img"
    with pytest.raises(ValueError):
        export_range(p, 9, 2, out, max_bytes=8)
    with pytest.raises(ValueError):
        export_range(p, 0, 5, out, max_bytes=4)
    result = export_range(p, 2, 4, out, max_bytes=4)
    assert out.read_bytes() == b"2345"
    assert result["status"].endswith("NOT_IMAGE_CONFIRMED")
    assert p.read_bytes() == b"0123456789"


def test_failed_copy_cleanup(tmp_path):
    p = tmp_path / "out.img"
    with pytest.raises(EOFError):
        copy_exact(io.BytesIO(b"x"), p, 2)
    assert not p.exists()
    with pytest.raises(zipfile.BadZipFile):
        copy_exact(io.BytesIO(b"x"), p, 1, expected_crc=0)
    assert not p.exists()


def test_invalid_zip(tmp_path):
    with pytest.raises(zipfile.BadZipFile):
        zip_inventory_guard(io.BytesIO(b"PK\x03\x04invalid"))


def test_disguised_zip_and_unsupported_archive_report(tmp_path):
    root = tmp_path / "sources"
    root.mkdir()
    make_zip(root / "backup.bin", [("pendrive.img", qcow())])
    (root / "old.7z").write_bytes(b"7z\xbc\xaf\x27\x1c")
    report = tmp_path / "scan.jsonl"
    assert scan(root, report, minimum=1, budget=MIB, optional=False) == 0
    rows = [json.loads(x) for x in report.read_text().splitlines()]
    assert any(r.get("status") == "PREFIX_INSPECTED" for r in rows)
    assert any(r.get("status") == "BACKEND_NOT_ENABLED" for r in rows)
    assert rows[-1]["status"] == "complete_with_limits"


def test_report_inside_source_refused(tmp_path):
    with pytest.raises(ValueError):
        scan(tmp_path, tmp_path / "scan.jsonl", minimum=1, budget=MIB, optional=False)


def test_encrypted_flag_reported_without_read(tmp_path):
    p = tmp_path / "source.zip"
    make_zip(p, [("pendrive.img", qcow())])
    raw = bytearray(p.read_bytes())
    central = raw.index(b"PK\x01\x02")
    raw[6] |= 1
    raw[central + 8] |= 1
    p.write_bytes(raw)
    with p.open("rb") as f:
        row, = zip_rows(f)
    assert row["status"] == "ENCRYPTED_NOT_INSPECTED"
    with pytest.raises(ValueError):
        export_zip(p, 0, tmp_path / "out.img", max_bytes=MIB)


def test_duplicate_names_have_distinct_member_indices(tmp_path):
    p = tmp_path / "source.zip"
    with pytest.warns(UserWarning, match="Duplicate name"):
        make_zip(p, [("pendrive.img", b"first"), ("pendrive.img", b"second")])
    result = export_zip(p, 1, tmp_path / "out.img", max_bytes=MIB)
    assert result["member_index"] == 1
    assert (tmp_path / "out.img").read_bytes() == b"second"

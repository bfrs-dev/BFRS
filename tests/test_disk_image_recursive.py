import io
import struct
import zipfile

from bfrs.tools.disk_image_recursive import Limits, RecursiveScan


def zipped(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return stream.getvalue()


def fat12():
    b = bytearray(2880 * 512)
    b[:3] = b"\xeb\x3c\x90"
    struct.pack_into("<H", b, 11, 512)
    b[13] = 1
    struct.pack_into("<H", b, 14, 1)
    b[16] = 2
    struct.pack_into("<HH", b, 17, 224, 2880)
    b[21] = 0xf0
    struct.pack_into("<H", b, 22, 9)
    b[510:512] = b"\x55\xaa"
    b[512:515] = b"\xf0\xff\xff"
    b[5120:5123] = b"\xf0\xff\xff"
    return bytes(b)


def runner(tmp_path, *, carve=False, **kwargs):
    work = tmp_path / "work"
    work.mkdir()
    events = []
    obj = RecursiveScan(work, Limits(**kwargs), events.append, carve_raw=carve)
    return obj, events


def test_nested_zip_provenance_and_deduplication(tmp_path):
    root = tmp_path / "root.zip"
    payload = fat12()
    root.write_bytes(zipped([("inner.zip", zipped([("pendrive.img", payload)])),
                            ("same.img", payload)]))
    obj, events = runner(tmp_path)
    summary = obj.run([root])
    assert summary["nodes"] == 3
    assert summary["errors"] == 0
    assert len([r for r in events if r["type"] == "duplicate"]) == 1
    assert any(r["type"] == "duplicate" and r["depth"] == 2 for r in events)
    assert any(r["type"] == "raw_candidate" and r["status"] == "HOST_FILESYSTEM" for r in events)


def test_depth_limit(tmp_path):
    root = tmp_path / "root.zip"
    root.write_bytes(zipped([("pendrive.img", fat12())]))
    obj, events = runner(tmp_path, depth=0)
    summary = obj.run([root])
    assert summary["nodes"] == 1
    assert summary["charged_export_bytes"] == 0
    assert any(r.get("reason") == "depth" for r in events)


def test_export_budget(tmp_path):
    root = tmp_path / "root.zip"
    root.write_bytes(zipped([("pendrive.img", fat12())]))
    obj, events = runner(tmp_path, export_bytes=1024)
    summary = obj.run([root])
    assert summary["charged_export_bytes"] == 0
    assert any(r.get("reason") == "export_bytes" for r in events)


def test_raw_carve_is_opt_in(tmp_path):
    root = tmp_path / "root.img"
    root.write_bytes(bytes(1024) + fat12())
    obj, events = runner(tmp_path)
    summary = obj.run([root])
    assert summary["nodes"] == 1
    assert any(r["type"] == "raw_candidate" and r["offset"] == 1024
               and r["status"] == "METADATA_VALIDATED" for r in events)


def test_raw_carve_preserves_uncertainty(tmp_path):
    root = tmp_path / "root.img"
    root.write_bytes(bytes(1024) + fat12())
    obj, events = runner(tmp_path, carve=True)
    summary = obj.run([root])
    assert summary["nodes"] == 2
    assert summary["errors"] == 0
    exported, = [r for r in events if r["type"] == "export"]
    assert exported["status"] == "CONTIGUOUS_RANGE_EXPORTED_NOT_IMAGE_CONFIRMED"
    assert exported["offset"] == 1024


def test_duplicate_roots(tmp_path):
    p = tmp_path / "a.img"
    q = tmp_path / "b.img"
    p.write_bytes(bytes(512))
    q.write_bytes(p.read_bytes())
    obj, events = runner(tmp_path)
    assert obj.run([p, q])["nodes"] == 1
    assert any(r["type"] == "duplicate" and r["parent"] is None for r in events)


def test_hash_budget(tmp_path):
    p = tmp_path / "a.img"
    q = tmp_path / "b.img"
    p.write_bytes(bytes(512))
    q.write_bytes(bytes(512))
    obj, events = runner(tmp_path, scan_bytes=512)
    result = obj.run([p, q])
    assert result["root_hash_bytes"] == 512
    assert any(r.get("reason") == "root_hash_bytes" for r in events)

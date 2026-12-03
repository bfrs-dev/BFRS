import json

import pytest

from bfrs.tools.disk_image_checkpoint import Journal, identity
from bfrs.tools.disk_image_mft_report import correlate
from bfrs.application.disk_image_view import read_page
from tests.test_ntfs_bitcoin_artifacts import (
    CLUSTER, image_with, file_record, filename, data_nonresident, run,
)


def setup_scan(tmp_path, *, deleted=False, partial=False):
    root = file_record(5, (filename(".", parent=5),), directory=True)
    folder = file_record(6, (filename("Backup", parent=5),), directory=True)
    record = file_record(7, (filename("pendrive.img", parent=6),
                            data_nonresident(run(2, 40) + b"\x00", 1)),
                         allocated=not deleted)
    data = bytearray(image_with({5: root, 6: folder, 7: record}))
    offset = 40 * CLUSTER
    data[offset:offset+8] = b"QFI\xfb\x00\x00\x00\x02"
    source = tmp_path / "source.img"
    source.write_bytes(data)
    db = tmp_path / "scan.sqlite"
    j = Journal(db, identity(source, True))
    if not partial:
        j.append(0, len(data), [
            {"type": "finding", "source": str(source), "kind": "NTFS", "offset": 0,
             "status": "HOST_FILESYSTEM"},
            {"type": "finding", "source": str(source), "kind": "QCOW", "offset": offset,
             "status": "SIGNATURE_ONLY"},
        ])
    j.close()
    return source, db, offset


@pytest.mark.parametrize("deleted", [False, True])
def test_real_ntfs_record_correlation(tmp_path, deleted):
    source, db, offset = setup_scan(tmp_path, deleted=deleted)
    old = db.read_bytes()
    out = tmp_path / "mft.jsonl"
    code = correlate(db, out)
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert code in (0, 1)
    assert rows[-1]["status"] in ("complete", "complete_with_limits")
    name, = [r for r in rows if r.get("type") == "mft_name_candidate" and r["mft_record"] == 7]
    assert name["filename"] == "pendrive.img"
    assert name["path"].endswith("Backup\\pendrive.img")
    hit, = [r for r in rows if r.get("type") == "file_association" and r["mft_record"] == 7]
    assert hit["offset"] == offset and hit["logical_offset"] == 0
    assert hit["allocated"] is not deleted
    assert hit["extent_trust"] == ("stale_possible" if deleted else "current_metadata")
    assert rows[-1]["raw_reviewed"] == 1
    assert rows[-1]["unique_candidate_offsets"] == 1
    assert rows[-1]["retained_extents"] >= 1
    assert db.read_bytes() == old
    assert read_page(out, status_filter=hit["extent_trust"])["rows"]


def test_partial_checkpoint_keeps_name_hints(tmp_path):
    _, db, _ = setup_scan(tmp_path, partial=True)
    out = tmp_path / "mft.jsonl"
    assert correlate(db, out) == 1
    rows = [json.loads(line) for line in out.read_text().splitlines()]
    assert rows[0]["raw_snapshot_complete"] is False
    assert rows[-1]["status"] == "complete_with_limits"
    assert rows[-1]["mft_names"] >= 1
    assert rows[-1]["associations"] == 0


def test_stop_preserves_partial_report(tmp_path):
    _, db, _ = setup_scan(tmp_path)
    out = tmp_path / "mft.jsonl"
    assert correlate(db, out, should_stop=lambda: True) == 130
    assert json.loads(out.read_text().splitlines()[-1])["status"] == "interrupted"


def test_changed_source_rejected(tmp_path):
    source, db, _ = setup_scan(tmp_path)
    with source.open("ab") as f:
        f.write(b"x")
    out = tmp_path / "mft.jsonl"
    with pytest.raises(ValueError, match="source changed"):
        correlate(db, out)
    assert not out.exists()


def test_no_ntfs_is_reported(tmp_path):
    source = tmp_path / "raw.img"
    source.write_bytes(bytes(1024))
    db = tmp_path / "scan.sqlite"
    j = Journal(db, identity(source, True))
    j.append(0, 1024, [])
    j.close()
    out = tmp_path / "mft.jsonl"
    assert correlate(db, out) == 1
    assert read_page(out, status_filter="NO_HOST_NTFS")["rows"]


def test_targeted_index_matches_full_index_without_retaining_context(tmp_path):
    from bfrs.tools.disk_image_mft import build_owner_index, OwnerIndex
    source, _, offset = setup_scan(tmp_path)
    full_events, targeted_events = [], []
    full = build_owner_index(source, {0: "NTFS"}, full_events.append)
    targeted = build_owner_index(source, {0: "NTFS"}, targeted_events.append,
                                 candidate_offsets=[offset, offset])
    assert type(targeted) is OwnerIndex
    assert list(targeted.lookup(offset)) == list(full.lookup(offset))
    assert len(targeted.ranges) <= len(full.ranges)
    assert all(not any(k.startswith("_") for k in row) for _, _, row in targeted.ranges)
    assert targeted_events == full_events
    empty_events = []
    empty = build_owner_index(source, {0: "NTFS"}, empty_events.append,
                              candidate_offsets=[])
    assert empty.ranges == []
    assert empty_events == full_events


def test_targeted_extent_end_is_exclusive(tmp_path):
    from bfrs.tools.disk_image_mft import build_owner_index
    source, _, offset = setup_scan(tmp_path)
    end = offset + 8192
    index = build_owner_index(source, {0: "NTFS"}, lambda row: None,
                              candidate_offsets=[end])
    assert not any(row["mft_record"] == 7 for _, _, row in index.ranges)

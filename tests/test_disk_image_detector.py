from bfrs.core.chunk_reader import Chunk
from bfrs.scanners.disk_image_detector import DiskImageChunkDetector, TARGET_DISK_IMAGES


def qcow():
    return b"QFI\xfb\x00\x00\x00\x02" + bytes(504)


def run(chunk, source, start, end):
    return list(DiskImageChunkDetector().detect_chunk(
        chunk, source=str(source), ownership_start=start, ownership_end=end))


def test_disk_image_candidate_has_no_crypto_validation(tmp_path):
    p = tmp_path / "source.img"
    p.write_bytes(qcow())
    hit, = run(Chunk(0, p.read_bytes()), p, 0, 512)
    assert hit.target == TARGET_DISK_IMAGES
    assert hit.artifact_kind == "disk_image_candidate"
    assert hit.validation_status == "UNVALIDATED"
    assert hit.structural_status == "CANDIDATE"
    assert hit.safe_metadata["format"] == "QCOW"
    assert hit.safe_metadata["disk_image_status"] == "SIGNATURE_ONLY"
    assert hit.safe_fingerprint is None


def test_unaligned_chunk_and_absolute_offset(tmp_path):
    p = tmp_path / "source.img"
    data = bytes(512) + qcow() + bytes(512)
    p.write_bytes(data)
    hit, = run(Chunk(13, data[13:]), p, 13, len(data))
    assert (hit.start_offset, hit.end_offset) == (512, 1024)


def test_overlap_ownership_no_duplicate(tmp_path):
    p = tmp_path / "source.img"
    data = bytes(512) + qcow() + bytes(512)
    p.write_bytes(data)
    assert run(Chunk(0, data[:1024]), p, 0, 512) == []
    hit, = run(Chunk(512, data[512:]), p, 512, len(data))
    assert hit.start_offset == 512


def test_unaligned_magic_not_reported(tmp_path):
    p = tmp_path / "source.img"
    p.write_bytes(b"x" + qcow())
    assert run(Chunk(0, p.read_bytes()), p, 0, 513) == []


def test_signature_at_end_of_range(tmp_path):
    p = tmp_path / "source.img"
    p.write_bytes(qcow())
    hit, = run(Chunk(0, p.read_bytes()[:8]), p, 0, 8)
    assert hit.end_offset == 8


def test_detector_registry_opt_in():
    from bfrs.scanners.target_registry import (
        AVAILABLE_TARGETS, LEGACY_TARGETS, build_target_selection, parse_targets,
    )
    assert parse_targets("all") == frozenset(AVAILABLE_TARGETS)
    assert TARGET_DISK_IMAGES not in parse_targets("all")
    assert TARGET_DISK_IMAGES not in LEGACY_TARGETS
    selected = build_target_selection(parse_targets("disk-images"), include_mnemonics=False)
    assert selected.signatures == ()
    assert len(selected.chunk_detectors) == 1
    assert isinstance(selected.chunk_detectors[0], DiskImageChunkDetector)
    assert not any(isinstance(d, DiskImageChunkDetector) for d in
                   build_target_selection(LEGACY_TARGETS, include_mnemonics=False).chunk_detectors)


def test_scanner_identity_opt_in():
    from bfrs.recovery.unified_scan_checkpoint import build_scanner_identity
    kwargs = dict(signatures=(), mnemonic_enabled=False, bitcoin_context_enabled=False)
    old = build_scanner_identity(targets={"bitcoin-core"}, **kwargs)
    assert old["scanner_semantics_version"] == 2
    new = build_scanner_identity(targets={"bitcoin-core", TARGET_DISK_IMAGES}, **kwargs)
    assert new["scanner_semantics_version"] == 3
    assert old["identity_sha256"] != new["identity_sha256"]


def test_normalized_report_does_not_count_secret(tmp_path):
    from bfrs.reporting.finding_state import summarize_findings
    p = tmp_path / "source.img"
    p.write_bytes(qcow())
    hit, = run(Chunk(0, p.read_bytes()), p, 0, 512)
    summary = summarize_findings([hit])
    assert summary["crypto_valid_occurrences"] == 0
    assert summary["crypto_valid_unique_secrets"] == 0
    assert summary["review_candidates"] == 1

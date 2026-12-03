"""Optional disk-image candidate detector for the shared raw scan.

Only examines shared bytes. No carving, extra data reads or wallet recovery.
"""
from pathlib import Path

from bfrs.core.models import RawHit
from bfrs.tools.disk_image_finder import SECTOR, scan_aligned_block


TARGET_DISK_IMAGES = "disk-images"
DISK_IMAGE_SCANNER_SEMANTICS = 3


class DiskImageChunkDetector:
    required_overlap = SECTOR - 1

    def detect_chunk(self, chunk, *, source, ownership_start, ownership_end, status=None):
        # A requested range can start at any byte, while disk structures are
        # located relative to the source's physical 512-byte alignment.
        skip = (-chunk.offset) % SECTOR
        if skip >= len(chunk.data):
            return
        base = chunk.offset + skip
        total = Path(source).stat().st_size
        data = chunk.data[skip:] if skip else chunk.data
        for hit in scan_aligned_block(data, base, total):
            if not ownership_start <= hit.offset < ownership_end:
                continue
            end = min(hit.offset + SECTOR, chunk.end_offset)
            yield RawHit(
                hit.offset, end, "disk_image_" + hit.kind.lower(),
                0.5 if hit.status == "STRUCTURE_VALID" else 0.3, source,
                target=TARGET_DISK_IMAGES, artifact_kind="disk_image_candidate",
                structural_status="CANDIDATE", validation_status="UNVALIDATED",
                reason_codes=("DISK_IMAGE_" + hit.status,),
                safe_metadata={"format": hit.kind, "disk_image_status": hit.status,
                               "declared_bytes": hit.declared_bytes,
                               "detail": hit.detail,
                               "recovery_relevance": "CONTEXT_REVIEW"},
                recommended_recovery_action="DISK_IMAGE_STRUCTURE_REVIEW",
            )

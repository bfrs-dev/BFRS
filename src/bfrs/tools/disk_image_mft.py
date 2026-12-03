"""Optional NTFS extent correlation using the existing BFRS MFT parser.

An association means that a hit falls within a recorded initialized file
extent. Deleted records may be stale; overlapping claims are preserved.
"""
from bisect import bisect_left, bisect_right

from bfrs.recovery.ntfs_bitcoin_artifacts import NTFSBitcoinArtifactLocator
from bfrs.tools.disk_image_finder import name_findings


class OwnerIndex:
    def __init__(self, ranges):
        self.ranges = sorted(ranges, key=lambda x: (x[0], x[1]))
        self.starts = [r[0] for r in self.ranges]
        self.max_ends = []
        end = 0
        for _, stop, _ in self.ranges:
            end = max(end, stop)
            self.max_ends.append(end)

    def lookup(self, offset):
        i = bisect_right(self.starts, offset) - 1
        while i >= 0 and self.max_ends[i] > offset:
            start, end, metadata = self.ranges[i]
            if start <= offset < end:
                yield {**metadata, "logical_offset": metadata["extent_logical_start"] + offset - start}
            i -= 1


def build_owner_index(source, host, emit, *, should_stop=None, progress=None, candidate_offsets=None):
    """When offsets are supplied, retain only matching extents and resolved paths.

    The shared NTFS parser still builds one volume's MFT record map at a time.
    An empty offset collection still inventories all candidate filenames.
    """
    offsets = None if candidate_offsets is None else sorted(set(candidate_offsets))
    def check_stop():
        if should_stop is not None and should_stop():
            raise KeyboardInterrupt

    def index_progress(value):
        check_stop()
        if progress is not None:
            progress({'phase': 'mft', 'items': value.records_processed,
                      'total_records': value.total_records})

    ranges = []
    # Matching backup boot sectors are also in host. Index only the first
    # boot sector per discovered volume; backups do not have valid MFT maps.
    covered = []
    for offset, kind in sorted(host.items()):
        if kind != "NTFS" or any(a <= offset < b for a, b in covered):
            continue
        check_stop()
        locator = NTFSBitcoinArtifactLocator()
        result = locator.index(source, volume_offset=offset, progress=index_progress)
        context = locator.stale_recovery_context
        emit({"type": "mft_index", "volume_offset": offset,
              "records_scanned": result.mft_records_scanned,
              "diagnostics": list(result.diagnostics),
              "incomplete": result.mft_stream_may_be_incomplete or context is None,
              "kind": "MFT", "status": "MFT_INDEX_INCOMPLETE" if (result.mft_stream_may_be_incomplete or context is None) else "MFT_INDEXED"})
        if context is None:
            continue
        covered.append((offset, context.boot.volume_end))
        cluster = context.boot.cluster_size
        for record in context.current_records.values():
            check_stop()
            data = record.data
            if record.directory or not record.aliases or data is None:
                continue
            path, partial = None, True
            path_resolved = False
            name = locator._primary_alias(record.aliases).filename
            if name_findings(name, data.logical_size, 16 * 1024 * 1024):
                path, partial = locator._path(record, context.current_records)
                path_resolved = True
                emit({"type": "mft_name_candidate", "volume_offset": offset,
                      "mft_record": record.number, "sequence": record.sequence,
                      "filename": name, "path": path, "partial_path": partial,
                      "logical_size": data.logical_size, "allocated": record.allocated,
                      "data_state": data.state,
                      "status": "MFT_NAME_ONLY", "kind": "MFT_NAME",
                      "extent_trust": "current_metadata" if record.allocated else "stale_possible"})
            if data.resident or data.state != "nonresident_extent_map_only":
                continue
            initialized = min(data.logical_size, data.initialized_size)
            for extent in data.extents:
                start, end = extent.physical_byte_start, extent.physical_byte_end
                logical = extent.vcn_start * cluster
                if extent.sparse or start is None or end is None or logical >= initialized:
                    continue
                end = min(end, start + initialized - logical)
                if not offset <= start < end <= context.boot.volume_end:
                    continue
                if offsets is not None:
                    i = bisect_left(offsets, start)
                    if i == len(offsets) or offsets[i] >= end:
                        continue
                metadata = {"volume_offset": offset,
                    "mft_record": record.number, "sequence": record.sequence,
                    "filename": name, "allocated": record.allocated,
                    "logical_size": data.logical_size,
                    "extent_trust": "current_metadata" if record.allocated else "stale_possible",
                    "extent_logical_start": logical}
                if offsets is None:
                    # Streaming raw scanner has no complete hit list.
                    metadata.update(_record=record, _context=context, _locator=locator)
                else:
                    if not path_resolved:
                        path, partial = locator._path(record, context.current_records)
                        path_resolved = True
                    metadata.update(path=path, partial_path=partial)
                ranges.append((start, end, metadata))
        # In targeted mode no extent retains the parser or its record map.
        # Release references before parsing another NTFS volume.
        del context, locator, result
    return MftOwnerIndex(ranges) if offsets is None else OwnerIndex(ranges)



class MftOwnerIndex(OwnerIndex):
    def lookup(self, offset):
        for row in super().lookup(offset):
            record = row.pop("_record")
            context = row.pop("_context")
            locator = row.pop("_locator")
            row["path"], row["partial_path"] = locator._path(record, context.current_records)
            yield row

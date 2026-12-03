import io
import struct
import zlib

from bfrs.tools.disk_image_finder import boot_sector, scan_aligned_block
from bfrs.tools.disk_image_validation import discover_host, validate_candidate, read_at
from bfrs.tools.disk_image_mft import OwnerIndex


def fat12():
    b = bytearray(512)
    b[:3] = b"\xeb\x3c\x90"
    struct.pack_into("<H", b, 11, 512)
    b[13] = 1
    struct.pack_into("<H", b, 14, 1)
    b[16] = 2
    struct.pack_into("<HH", b, 17, 224, 2880)
    b[21] = 0xf0
    struct.pack_into("<H", b, 22, 9)
    b[510:] = b"\x55\xaa"
    return b


def test_fat_secondary_and_host():
    data = bytearray(2880 * 512)
    data[:512] = fat12()
    data[512:515] = b"\xf0\xff\xff"
    data[5120:5123] = b"\xf0\xff\xff"
    stream = io.BytesIO(data)
    hit = boot_sector(data[:512], len(data))
    assert hit.kind == "FAT12"
    assert validate_candidate(stream, len(data), hit).status == "METADATA_VALIDATED"
    host = discover_host(stream, len(data))
    assert host == {0: "FAT12"}
    assert validate_candidate(stream, len(data), hit, host).status == "HOST_FILESYSTEM"


def test_invalid_fat_and_truncated():
    data = fat12() + bytes(2880 * 512 - 512)
    hit = boot_sector(data[:512], len(data))
    assert validate_candidate(io.BytesIO(data), len(data), hit).status == "STRUCTURE_VALID"
    assert boot_sector(data[:512], 512).status == "IMAGE_FRAGMENT"


def test_embedded_fat_not_host():
    start = 1024
    data = bytearray(start + 2880 * 512)
    data[start:start + 512] = fat12()
    data[start + 512:start + 515] = b"\xf0\xff\xff"
    stream = io.BytesIO(data)
    assert discover_host(stream, len(data)) == {}
    hits = list(scan_aligned_block(bytes(data), 0, len(data)))
    hit = next(h for h in hits if h.offset == start)
    assert validate_candidate(stream, len(data), hit, {}).status == "METADATA_VALIDATED"


def test_bounds():
    stream = io.BytesIO(b"abcdef")
    assert read_at(stream, 6, 1, 3) == b"bcd"
    assert read_at(stream, 6, -1, 1) == b""
    assert read_at(stream, 6, 5, 2) == b""


def test_overlapping_owners():
    index = OwnerIndex([
        (100, 300, {"extent_logical_start": 512, "mft_record": 1}),
        (150, 160, {"extent_logical_start": 0, "mft_record": 2}),
    ])
    assert {r["mft_record"] for r in index.lookup(155)} == {1, 2}
    assert list(index.lookup(200))[0]["logical_offset"] == 612
    assert list(index.lookup(300)) == []


def test_gpt_crc_and_host_partition():
    data = bytearray(4096 * 512)
    data[510:512] = b"\x55\xaa"
    data[450] = 0xee
    struct.pack_into("<II", data, 454, 1, 4095)
    array = bytearray(128 * 128)
    array[0] = 1
    array[16] = 2
    struct.pack_into("<QQ", array, 32, 64, 2943)
    data[1024:1024 + len(array)] = array
    h = bytearray(512)
    h[:8] = b"EFI PART"
    struct.pack_into("<II", h, 8, 0x10000, 92)
    struct.pack_into("<QQQQ", h, 24, 1, 4095, 34, 4062)
    struct.pack_into("<QIII", h, 72, 2, 128, 128, zlib.crc32(array))
    struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
    data[512:1024] = h
    data[64*512:65*512] = fat12()
    host = discover_host(io.BytesIO(data), len(data))
    assert host[512] == "GPT_HEADER"
    assert host[64*512] == "FAT12"
    data[1024] ^= 1
    assert discover_host(io.BytesIO(data), len(data)) == {}


def test_gpt_missing_tail_only_when_all_partitions_fit():
    # Primary header and array intact; declared disk extends past image.
    data = bytearray(4096 * 512)
    data[510:512] = b"\x55\xaa"
    data[450] = 0xee
    struct.pack_into("<II", data, 454, 1, 0xffffffff)
    array = bytearray(128 * 128)
    array[0], array[16] = 1, 2
    h = bytearray(512)
    h[:8] = b"EFI PART"
    struct.pack_into("<II", h, 8, 0x10000, 92)
    struct.pack_into("<QQQQ", h, 24, 1, 4783, 34, 4750)

    def image(end):
        struct.pack_into("<QQ", array, 32, 64, end)
        struct.pack_into("<QIII", h, 72, 2, 128, 128, zlib.crc32(array))
        struct.pack_into("<I", h, 16, 0)
        struct.pack_into("<I", h, 16, zlib.crc32(h[:92]))
        data[512:1024] = h
        data[1024:1024 + len(array)] = array
        data[64*512:65*512] = fat12()
        return io.BytesIO(data)

    assert discover_host(image(2943), len(data)) == {}
    host = discover_host(image(2943), len(data), allow_missing_gpt_backup=True)
    assert host == {0: "PROTECTIVE_MBR", 512: "GPT_HEADER", 64*512: "FAT12"}
    # Even in recovery mode, reject a partition extending beyond image.
    assert discover_host(image(4200), len(data), allow_missing_gpt_backup=True) == {}
    damaged = image(2943)
    damaged.seek(1024)
    damaged.write(b"\xff")
    assert discover_host(damaged, len(data), allow_missing_gpt_backup=True) == {}

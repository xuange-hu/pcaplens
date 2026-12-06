"""Reader/writer round-trips.

The fixtures are built in Python rather than checked in as .pcap binaries:
a reviewer can read what the bytes are supposed to be, and a capture built
by the code under test cannot drift away from the parser.
"""

from __future__ import annotations

import struct

import pytest

from pcaplens.pcap import (
    PcapError,
    info,
    read,
    sniff_format,
    write_pcap,
    write_pcapng,
)
from pcaplens.synth import demo_capture, eth

ETH_IP4 = 0x0800


def _sample() -> list[tuple[float, bytes]]:
    return [(1.5, b"\x01" * 54), (2.25, b"\x02" * 60), (3.0, b"\x03" * 13)]


def test_write_then_read_roundtrip(tmp_path):
    path = tmp_path / "rt.pcap"
    write_pcap(str(path), _sample())
    packets = list(read(str(path)))
    assert [p.number for p in packets] == [1, 2, 3]
    assert [p.data for p in packets] == [b"\x01" * 54, b"\x02" * 60, b"\x03" * 13]
    assert [p.original_length for p in packets] == [54, 60, 13]
    assert packets[1].timestamp == pytest.approx(2.25)


def test_pcap_info_reports_linktype_and_magic(tmp_path):
    path = tmp_path / "info.pcap"
    write_pcap(str(path), _sample())
    meta = info(str(path))
    assert meta.format == "pcap"
    assert meta.link_type == 1
    assert meta.byte_order == "little"
    assert meta.snaplen == 65535


def test_big_endian_and_nanosecond_magics_are_understood(tmp_path):
    """The magic alone decides endianness and timestamp resolution."""
    frames = _sample()
    # the magic is a NUMBER: pack it in the target endianness and the on-disk
    # bytes come out right (0xA1B2C3D4 packed little-endian is d4 c3 b2 a1).
    for magic, endian, div in (
        (0xA1B2C3D4, ">", 1_000_000),
        (0xA1B2CD34, ">", 1_000_000_000),
        (0xA1B2C3D4, "<", 1_000_000),
        (0xA1B2CD34, "<", 1_000_000_000),
    ):
        label = "be" if endian == ">" else "le"
        path = tmp_path / f"m{magic:x}-{label}.pcap"
        with open(path, "wb") as fh:
            fh.write(struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 65535, 1))
            for ts, data in frames:
                sec = int(ts)
                frac = int(round((ts - sec) * div)) % div
                fh.write(struct.pack(endian + "IIII", sec, frac, len(data), len(data)))
                fh.write(data)
        packets = list(read(str(path)))
        assert len(packets) == 3
        assert packets[0].timestamp == pytest.approx(1.5)


def test_pcapng_roundtrip_keeps_payload(tmp_path):
    path = tmp_path / "rt.pcapng"
    write_pcapng(str(path), _sample())
    packets = list(read(str(path)))
    assert [p.data for p in packets] == [b"\x01" * 54, b"\x02" * 60, b"\x03" * 13]
    assert info(str(path)).format == "pcapng"


def test_simple_packet_preserves_wire_length_and_excludes_padding(tmp_path):
    def block(kind, body):
        size = 12 + len(body)
        return struct.pack('<II', kind, size) + body + struct.pack('<I', size)

    header = block(0x0A0D0D0A, struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1))
    payload = bytes(range(57))
    sections = []
    for snap, length in ((0, 57), (13, 13)):
        idb = block(1, struct.pack('<HHI', 1, 0, snap))
        body = struct.pack('<I', 57) + payload[:length] + bytes((-length) % 4)
        sections.append(header + idb + block(3, body))
    path = tmp_path / 'simple.pcapng'
    path.write_bytes(b''.join(sections))
    packets = list(read(str(path)))
    assert [(p.original_length, p.data) for p in packets] == [(57, payload), (57, payload[:13])]


def test_pcapng_padding_is_not_returned_as_payload(tmp_path):
    """EPB pads to 4 bytes; the pad must not leak into the packet."""
    path = tmp_path / "pad.pcapng"
    write_pcapng(str(path), [(1.0, b"\xaa\xbb\xcc")])  # 3 bytes -> 1 pad byte
    packet = next(iter(read(str(path))))
    assert packet.data == b"\xaa\xbb\xcc"
    assert packet.original_length == 3


def test_unknown_pcapng_blocks_are_skipped(tmp_path):
    path = tmp_path / "unknown.pcapng"
    write_pcapng(str(path), _sample())
    with open(path, "rb") as fh:
        blob = fh.read()
    # Walk the real blocks to find where the first EPB (type 6) starts. The IDB
    # carries interface options, so its size is not the bare 20-byte header --
    # hardcoding an offset spliced into the middle of the IDB.
    pos = 0
    header_end = None
    while pos + 8 <= len(blob):
        btype, blen = struct.unpack(">II", blob[pos:pos + 8])
        if btype == 0x06:
            header_end = pos
            break
        pos += blen
    assert header_end is not None
    body = struct.pack(">II", 0xDEADBEEF, 0xCAFEBABE)
    block = struct.pack(">II", 0x0BADC0DE, 12 + len(body)) + body + struct.pack(">I", 12 + len(body))
    with open(path, "wb") as fh:
        fh.write(blob[:header_end] + block + blob[header_end:])
    assert len(list(read(str(path)))) == 3


def test_sniff_format_rejects_garbage():
    with pytest.raises(PcapError, match="not a recognised capture file"):
        sniff_format(b"%PDF")
    with pytest.raises(PcapError):
        sniff_format(b"ab")


def test_empty_file_is_rejected(tmp_path):
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    with pytest.raises(PcapError):
        list(read(str(path)))


def test_captured_smaller_than_wire_length_is_flagged(tmp_path):
    """A frame clipped by snaplen is incomplete, not missing."""
    path = tmp_path / "clipped.pcap"
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        fh.write(struct.pack("<IIII", 1, 0, 20, 1500))
        fh.write(b"\x00" * 20)
    packet = next(iter(read(str(path))))
    assert packet.truncated is True
    assert packet.captured_length == 20
    assert packet.original_length == 1500


def test_reader_is_lazy_over_a_large_file(tmp_path):
    """The generator must not load the whole file into memory."""
    path = tmp_path / "many.pcap"
    frames = [(i * 0.001, eth("02:00:00:00:00:01", "02:00:00:00:00:02", ETH_IP4, b"\x00" * 40))
              for i in range(500)]
    write_pcap(str(path), frames)
    seen = 0
    for packet in read(str(path)):
        seen += 1
        if seen == 10:
            break
    assert seen == 10


def test_demo_capture_writes_a_usable_file(tmp_path):
    path = tmp_path / "demo.pcap"
    write_pcap(str(path), demo_capture())
    packets = list(read(str(path)))
    assert len(packets) == 12
    assert all(p.link_type == 1 for p in packets)



def _build_pcapng_external(endian: str, ts: float, payload: bytes) -> bytes:
    """Build a pcapng by hand, independent of this project's writer.

    Self-generated fixtures that use write_pcapng cannot catch a writer that
    gets the BOM or timestamp encoding wrong: both sides agree on the same
    mistake. Constructing the bytes here breaks that circularity.
    """
    def block(btype: int, body: bytes) -> bytes:
        pad = b"\x00" * ((4 - len(body) % 4) % 4)
        length = 12 + len(body) + len(pad)
        return (struct.pack(endian + "II", btype, length) + body + pad
                + struct.pack(endian + "I", length))

    shb = struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)
    idb = (struct.pack(endian + "HHI", 1, 0, 65535)
           + struct.pack(endian + "HHB3x", 9, 1, 6)
           + struct.pack(endian + "HH", 0, 0))
    ticks = int(round(ts * 1_000_000))
    epb = (struct.pack(endian + "IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF,
                       len(payload), len(payload)) + payload)
    return block(0x0A0D0D0A, shb) + block(1, idb) + block(6, epb)


@pytest.mark.parametrize("endian", [">", "<"])
def test_pcapng_reader_honours_section_byte_order(tmp_path, endian):
    """CRITICAL regression: little-endian pcapng read as big-endian = 0 packets."""
    path = tmp_path / "ext.pcapng"
    payload = b"\xde\xad\xbe\xef" * 4
    ts = 1700000000.5
    path.write_bytes(_build_pcapng_external(endian, ts, payload))
    packets = list(read(str(path)))
    assert len(packets) == 1
    assert packets[0].data == payload
    assert packets[0].timestamp == pytest.approx(ts)
    want = "big" if endian == ">" else "little"
    assert info(str(path)).byte_order == want


def test_write_pcapng_bom_and_timestamp_match_external_tools(tmp_path):
    """CRITICAL regression: correct SHB byte-order magic + 64-bit tick encoding."""
    path = tmp_path / "out.pcapng"
    ts = 1700000000.5
    payload = b"\xaa" * 14
    write_pcapng(str(path), [(ts, payload)])
    raw = path.read_bytes()
    assert raw[8:12] == b"\x1a\x2b\x3c\x4d"  # not the block type
    pk = list(read(str(path)))
    assert len(pk) == 1 and pk[0].timestamp == pytest.approx(ts)


def test_pcap_huge_declared_length_reads_only_remaining_bytes(tmp_path):
    """A tiny file must not cause a 2 GiB allocation for one bogus caplen."""
    path = tmp_path / "huge.pcap"
    raw = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    raw += struct.pack("<IIII", 1, 0, 0x7FFFFFFF, 0x7FFFFFFF)
    path.write_bytes(raw)
    packets = list(read(str(path)))
    assert len(packets) == 1
    assert packets[0].data == b""
    assert packets[0].original_length == 0x7FFFFFFF


def test_if_tsresol_binary_resolution_uses_powers_of_two():
    """if_tsresol with the high bit set is a negative power of two. 0x86 is
    2^-6 (64 ticks/sec), not 10^6; treating it as decimal skewed every
    timestamp in the section by 15625x."""
    from pcaplens.pcap import _parse_tsresol
    assert _parse_tsresol(b"\x06") == 1_000_000   # 10^6, decimal
    assert _parse_tsresol(b"\x09") == 1_000_000_000  # 10^9
    assert _parse_tsresol(b"\x86") == 64           # 2^6, binary
    assert _parse_tsresol(b"\x89") == 512          # 2^9


def test_block_with_mismatched_trailing_length_is_rejected(tmp_path):
    """pcapng frames each block with the same length at head and tail. A block
    whose tail length disagrees means corruption/tampering and must be
    reported, not silently consumed."""
    from pcaplens.pcap import PcapError as _PE
    path = tmp_path / "corrupt.pcapng"
    write_pcapng(str(path), _sample())
    blob = bytearray(path.read_bytes())
    # find the first EPB and corrupt its trailing length field
    pos = 0
    while pos + 8 <= len(blob):
        btype, blen = struct.unpack(">II", blob[pos:pos + 8])
        if btype == 0x06:
            struct.pack_into(">I", blob, pos + blen - 4, blen ^ 0xFF)
            break
        pos += blen
    path.write_bytes(bytes(blob))
    with pytest.raises(_PE):
        list(read(str(path)))

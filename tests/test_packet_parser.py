"""Parser tests: real PCAP/PCAPNG files, edge cases and inspector details."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from netrix.core.packet_parser import (
    CaptureCancelled,
    CaptureError,
    PacketParser,
    read_capture,
    validate_capture_file,
)
from netrix.core.packet_record import CaptureSession
from tests.helpers import SAMPLE_PCAP, SAMPLE_PCAPNG, make_record


def test_validate_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="not found"):
        validate_capture_file(tmp_path / "nope.pcap")


def test_validate_rejects_directory(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="not a file"):
        validate_capture_file(tmp_path)


def test_validate_rejects_empty_and_bad_magic(tmp_path: Path) -> None:
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    with pytest.raises(CaptureError, match="empty"):
        validate_capture_file(empty)

    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a capture at all")
    with pytest.raises(CaptureError, match="not a recognized"):
        validate_capture_file(bad)

    tiny = tmp_path / "tiny.pcap"
    tiny.write_bytes(b"\xd4\xc3")
    with pytest.raises(CaptureError, match="too small"):
        validate_capture_file(tiny)


def test_validate_accepts_sample() -> None:
    assert validate_capture_file(SAMPLE_PCAP) == SAMPLE_PCAP.resolve()


def test_sample_pcap_parses(demo_session: CaptureSession) -> None:
    assert demo_session.packet_count == 18
    assert demo_session.file_name == "netrix-demo.pcap"
    assert demo_session.malformed_packets == 0
    assert demo_session.truncated is False
    assert demo_session.warnings == ()
    assert demo_session.link_types == (1,)
    assert demo_session.file_size > 0
    assert demo_session.duration == pytest.approx(29.751, abs=0.01)
    assert demo_session.total_bytes == sum(record.length for record in demo_session.records)
    assert demo_session.timestamped_packet_count == 18
    assert [record.number for record in demo_session.records] == list(range(1, 19))

    protocols = {record.protocol for record in demo_session.records}
    assert {"ARP", "DNS", "TCP", "HTTP", "ICMP", "UDP", "ICMPv6", "Other"} <= protocols

    http_get = next(record for record in demo_session.records if record.info.startswith("GET /index.html"))
    assert http_get.protocol == "HTTP"
    assert http_get.source_ip == "192.168.1.42"
    assert http_get.destination_ip == "93.184.216.34"
    assert http_get.source_port == 49812
    assert http_get.destination_port == 80

    arp_request = demo_session.records[0]
    assert arp_request.protocol == "ARP"
    assert arp_request.source_mac == "02:42:ac:11:00:02"
    assert "Who has 192.168.1.1" in arp_request.info

    unknown = next(record for record in demo_session.records if record.protocol == "Other")
    assert unknown.source_ip is None
    assert unknown.display_source == "02:42:ac:11:00:02"
    assert "EtherType 0x88b5" in unknown.info


def test_sample_pcapng_matches_pcap(demo_session: CaptureSession) -> None:
    pcapng = read_capture(SAMPLE_PCAPNG)
    assert pcapng.packet_count == demo_session.packet_count
    assert [record.protocol for record in pcapng.records] == [
        record.protocol for record in demo_session.records
    ]
    assert [record.info for record in pcapng.records] == [
        record.info for record in demo_session.records
    ]
    assert pcapng.link_types == (1,)


def test_progress_and_packet_limit(demo_session: CaptureSession) -> None:
    events: list[tuple[int, str]] = []
    session = read_capture(
        SAMPLE_PCAP,
        progress=lambda percent, message: events.append((percent, message)),
        max_packets=5,
    )
    assert session.packet_count == 5
    assert session.truncated is True
    assert any("Packet limit" in warning for warning in session.warnings)
    assert events[0][0] == 0
    assert events[-1][0] == 100
    assert any("Parsed" in message for _, message in events)


def test_cancellation_stops_parsing() -> None:
    with pytest.raises(CaptureCancelled):
        read_capture(SAMPLE_PCAP, is_cancelled=lambda: True)


def test_truncated_capture_keeps_readable_packets(tmp_path: Path) -> None:
    broken = tmp_path / "truncated.pcap"
    data = SAMPLE_PCAP.read_bytes()
    broken.write_bytes(data[:-20])
    session = read_capture(broken)
    assert session.packet_count >= 1
    assert session.packet_count <= 18
    assert session.warnings


def test_parse_ipv4_fragment_is_flagged() -> None:
    packet = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="10.0.0.1", dst="10.0.0.2", id=7, flags="MF")
        / UDP(sport=1234, dport=5678)
        / Raw(b"fragment payload")
    )
    record = PacketParser().parse_packet(packet, number=1, link_type=1)
    assert record.info.startswith("[IPv4 fragment offset=0]")
    assert record.protocol in {"UDP", "IPv4"}


def test_inspector_rebuilds_layers(demo_session: CaptureSession) -> None:
    parser = PacketParser()
    http_record = next(record for record in demo_session.records if record.protocol == "HTTP")
    layers = parser.describe(http_record)
    names = [layer.name for layer in layers]
    assert names[0] == "Frame"
    assert "Ether" in names
    assert "IP" in names
    assert "TCP" in names
    assert "HTTP" in names
    http_fields = dict(next(layer for layer in layers if layer.name == "HTTP").fields)
    assert http_fields["Request method"] == "GET"
    assert http_fields["Request URI"] == "/index.html"

    arp_record = demo_session.records[0]
    arp_layers = parser.describe(arp_record)
    arp_fields = dict(next(layer for layer in arp_layers if layer.name == "ARP").fields)
    assert arp_fields["Sender IP"] == "192.168.1.42"
    assert arp_fields["Target IP"] == "192.168.1.1"


def test_inspector_handles_unparseable_bytes() -> None:
    record = make_record(1, raw_bytes=b"\xff\xff\xff", link_type=9999)
    layers = PacketParser().describe(record)
    assert layers[0].name == "Frame"
    assert any(layer.name in {"Raw", "Raw bytes"} for layer in layers)
    assert "Packet number" in dict(layers[0].fields)


def test_session_metadata_with_missing_timestamps() -> None:
    records = [
        make_record(1, timestamp=None),
        make_record(2, timestamp=100.0),
        make_record(3, timestamp=104.0),
    ]
    session = CaptureSession(path=Path("x.pcap"), file_size=10, records=records)
    assert session.first_timestamp == 100.0
    assert session.last_timestamp == 104.0
    assert session.duration == 4.0
    assert session.timestamped_packet_count == 2
    assert session.packet_count == 3

    untimed = CaptureSession(
        path=Path("y.pcap"),
        file_size=10,
        records=[make_record(1, timestamp=None)],
    )
    assert untimed.first_timestamp is None
    assert untimed.duration is None


def test_copied_capture_still_parses(tmp_path: Path) -> None:
    target = tmp_path / "copy.cap"
    shutil.copyfile(SAMPLE_PCAP, target)
    session = read_capture(target)
    assert session.packet_count == 18
    assert session.path.name == "copy.cap"

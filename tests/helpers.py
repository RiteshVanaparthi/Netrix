"""Test-only constants and packet-record factory helpers."""

from __future__ import annotations

from pathlib import Path

from netrix.core.packet_record import PacketRecord

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLES_DIR = PROJECT_ROOT / "samples"
SAMPLE_PCAP = SAMPLES_DIR / "netrix-demo.pcap"
SAMPLE_PCAPNG = SAMPLES_DIR / "netrix-demo.pcapng"


def make_record(
    number: int,
    *,
    timestamp: float | None = 1_700_000_000.0,
    source_mac: str | None = "02:00:00:00:00:01",
    destination_mac: str | None = "02:00:00:00:00:02",
    source_ip: str | None = "10.0.0.1",
    destination_ip: str | None = "10.0.0.2",
    network_protocol: str = "IPv4",
    transport: str | None = "TCP",
    protocol: str = "TCP",
    source_port: int | None = 12345,
    destination_port: int | None = 80,
    length: int = 100,
    captured_length: int | None = None,
    info: str = "test packet",
    raw_bytes: bytes = b"\x00" * 60,
    link_type: int = 1,
) -> PacketRecord:
    return PacketRecord(
        number=number,
        timestamp=timestamp,
        source_mac=source_mac,
        destination_mac=destination_mac,
        source_ip=source_ip,
        destination_ip=destination_ip,
        network_protocol=network_protocol,
        transport=transport,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        length=length,
        captured_length=length if captured_length is None else captured_length,
        info=info,
        raw_bytes=raw_bytes,
        link_type=link_type,
    )

"""Normalized application-level packet and capture models.

Scapy objects are deliberately absent from this module. The parser converts a
Scapy packet into a PacketRecord and discards the Scapy object; protocol layer
details can be rebuilt from the retained raw bytes when the inspector needs
them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class LayerSummary:
    """A single protocol layer presented in the packet inspector."""

    name: str
    fields: tuple[tuple[str, str], ...] = ()


@dataclass(slots=True)
class PacketRecord:
    """Stable, UI-friendly representation of one captured frame."""

    number: int
    timestamp: float | None
    source_mac: str | None
    destination_mac: str | None
    source_ip: str | None
    destination_ip: str | None
    network_protocol: str
    transport: str | None
    protocol: str
    source_port: int | None
    destination_port: int | None
    length: int
    captured_length: int
    info: str
    raw_bytes: bytes
    link_type: int = 1

    # Optional protocol metadata used by advanced filters and diagnostics.
    # Defaults keep older callers and hand-built test records valid.
    tcp_flags: int | None = None
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    tcp_window: int | None = None
    tcp_payload_length: int = 0
    vlan_id: int | None = None
    arp_op: int | None = None

    dns_query: str | None = None
    dns_query_type: int | None = None
    dns_is_response: bool | None = None
    dns_rcode: int | None = None
    dns_answers: tuple[str, ...] = ()
    dns_transaction_id: int | None = None

    http_method: str | None = None
    http_host: str | None = None
    http_uri: str | None = None
    http_status: int | None = None

    dhcp_message_type: str | None = None
    dhcp_hostname: str | None = None

    @property
    def is_tcp(self) -> bool:
        return self.transport == "TCP"

    @property
    def tcp_syn(self) -> bool:
        return bool(self.tcp_flags is not None and self.tcp_flags & 0x002)

    @property
    def tcp_ack_flag(self) -> bool:
        return bool(self.tcp_flags is not None and self.tcp_flags & 0x010)

    @property
    def tcp_fin(self) -> bool:
        return bool(self.tcp_flags is not None and self.tcp_flags & 0x001)

    @property
    def tcp_rst(self) -> bool:
        return bool(self.tcp_flags is not None and self.tcp_flags & 0x004)

    @property
    def display_source(self) -> str:
        return self.source_ip or self.source_mac or "\u2014"

    @property
    def display_destination(self) -> str:
        return self.destination_ip or self.destination_mac or "\u2014"

    @property
    def has_timestamp(self) -> bool:
        return self.timestamp is not None


@dataclass(slots=True)
class CaptureSession:
    """A parsed capture file plus metadata used by every view and export."""

    path: Path
    file_size: int
    records: list[PacketRecord]
    link_types: tuple[int, ...] = ()
    warnings: tuple[str, ...] = ()
    malformed_packets: int = 0
    truncated: bool = False
    parse_seconds: float = 0.0
    extra_fields: dict[str, str] = field(default_factory=dict)

    @property
    def file_name(self) -> str:
        return self.path.name

    @property
    def packet_count(self) -> int:
        return len(self.records)

    @property
    def total_bytes(self) -> int:
        return sum(record.length for record in self.records)

    @property
    def first_timestamp(self) -> float | None:
        timestamps = [r.timestamp for r in self.records if r.timestamp is not None]
        return min(timestamps) if timestamps else None

    @property
    def last_timestamp(self) -> float | None:
        timestamps = [r.timestamp for r in self.records if r.timestamp is not None]
        return max(timestamps) if timestamps else None

    @property
    def duration(self) -> float | None:
        first = self.first_timestamp
        last = self.last_timestamp
        if first is None or last is None:
            return None
        return max(0.0, last - first)

    @property
    def timestamped_packet_count(self) -> int:
        return sum(1 for r in self.records if r.timestamp is not None)

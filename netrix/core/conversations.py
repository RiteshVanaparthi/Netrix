"""Bidirectional conversation aggregation.

Grouping rule
-------------
TCP and UDP packets are grouped by transport protocol plus the two unordered
endpoint ``(IP, port)`` pairs. Reverse-direction packets belong to the same
conversation. Protocols without ports (for example ICMP or ARP) are grouped by
protocol plus the unordered host pair (IP when available, otherwise MAC).
Packets that share only one endpoint are never merged.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from collections.abc import Sequence

from netrix.core.formatting import format_endpoint
from netrix.core.packet_record import PacketRecord

PORTED_TRANSPORTS = frozenset({"TCP", "UDP"})


@dataclass(frozen=True, slots=True)
class Endpoint:
    address: str | None
    port: int | None = None
    address_kind: str = "ip"

    @property
    def sort_key(self) -> tuple[str, str, int]:
        return (
            self.address_kind,
            (self.address or "").casefold(),
            self.port if self.port is not None else -1,
        )

    @property
    def display(self) -> str:
        return format_endpoint(self.address, self.port)


@dataclass(slots=True)
class Conversation:
    protocol: str
    endpoint_a: Endpoint
    endpoint_b: Endpoint
    packets_a_to_b: int = 0
    bytes_a_to_b: int = 0
    packets_b_to_a: int = 0
    bytes_b_to_a: int = 0
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    packet_numbers: list[int] = field(default_factory=list)

    @property
    def total_packets(self) -> int:
        return self.packets_a_to_b + self.packets_b_to_a

    @property
    def total_bytes(self) -> int:
        return self.bytes_a_to_b + self.bytes_b_to_a

    @property
    def duration(self) -> float | None:
        if self.first_timestamp is None or self.last_timestamp is None:
            return None
        return max(0.0, self.last_timestamp - self.first_timestamp)

    @property
    def key(self) -> str:
        return f"{self.protocol}|{self.endpoint_a.display}|{self.endpoint_b.display}"

    def observe(self, record: PacketRecord) -> None:
        source = _source_endpoint(record, self.protocol)
        destination = _destination_endpoint(record, self.protocol)
        if source == self.endpoint_a and destination == self.endpoint_b:
            self.packets_a_to_b += 1
            self.bytes_a_to_b += record.length
        elif source == self.endpoint_b and destination == self.endpoint_a:
            self.packets_b_to_a += 1
            self.bytes_b_to_a += record.length
        else:
            # Defensive fallback for records with unusual/missing endpoints.
            self.packets_a_to_b += 1
            self.bytes_a_to_b += record.length
        self.packet_numbers.append(record.number)
        if record.timestamp is not None:
            if self.first_timestamp is None or record.timestamp < self.first_timestamp:
                self.first_timestamp = record.timestamp
            if self.last_timestamp is None or record.timestamp > self.last_timestamp:
                self.last_timestamp = record.timestamp


@dataclass(frozen=True, slots=True)
class ConversationOverview:
    conversation_count: int
    protocol_counts: tuple[tuple[str, int], ...]
    total_packets: int
    total_bytes: int
    timestamp_range: tuple[float | None, float | None]


def _host(record: PacketRecord, *, source: bool) -> tuple[str | None, str]:
    ip = record.source_ip if source else record.destination_ip
    if ip:
        return ip, "ip"
    mac = record.source_mac if source else record.destination_mac
    if mac:
        return mac, "mac"
    return None, "unknown"


def _source_endpoint(record: PacketRecord, protocol: str) -> Endpoint:
    address, kind = _host(record, source=True)
    port = record.source_port if protocol in PORTED_TRANSPORTS else None
    return Endpoint(address, port, kind)


def _destination_endpoint(record: PacketRecord, protocol: str) -> Endpoint:
    address, kind = _host(record, source=False)
    port = record.destination_port if protocol in PORTED_TRANSPORTS else None
    return Endpoint(address, port, kind)


def _conversation_protocol(record: PacketRecord) -> str:
    if record.transport in PORTED_TRANSPORTS:
        return record.transport
    return record.transport or record.protocol or "Other"


def build_conversations(records: Sequence[PacketRecord]) -> list[Conversation]:
    conversations: dict[tuple[str, Endpoint, Endpoint], Conversation] = {}
    for record in records:
        protocol = _conversation_protocol(record)
        source = _source_endpoint(record, protocol)
        destination = _destination_endpoint(record, protocol)
        endpoint_a, endpoint_b = sorted((source, destination), key=lambda ep: ep.sort_key)
        key = (protocol, endpoint_a, endpoint_b)
        conversation = conversations.get(key)
        if conversation is None:
            conversation = Conversation(protocol, endpoint_a, endpoint_b)
            conversations[key] = conversation
        conversation.observe(record)

    result = list(conversations.values())
    result.sort(
        key=lambda conv: (
            conv.first_timestamp is None,
            conv.first_timestamp if conv.first_timestamp is not None else 0.0,
            conv.protocol.casefold(),
            conv.endpoint_a.sort_key,
            conv.endpoint_b.sort_key,
        )
    )
    return result


def summarize_conversations(conversations: Sequence[Conversation]) -> ConversationOverview:
    protocol_counts: dict[str, int] = {}
    total_packets = 0
    total_bytes = 0
    timestamps = [
        ts
        for conv in conversations
        for ts in (conv.first_timestamp, conv.last_timestamp)
        if ts is not None
    ]
    for conv in conversations:
        protocol_counts[conv.protocol] = protocol_counts.get(conv.protocol, 0) + 1
        total_packets += conv.total_packets
        total_bytes += conv.total_bytes
    return ConversationOverview(
        conversation_count=len(conversations),
        protocol_counts=tuple(
            sorted(protocol_counts.items(), key=lambda item: (-item[1], item[0].casefold()))
        ),
        total_packets=total_packets,
        total_bytes=total_bytes,
        timestamp_range=(min(timestamps), max(timestamps)) if timestamps else (None, None),
    )

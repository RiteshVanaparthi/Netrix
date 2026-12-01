"""Compare two PCAP/PCAPNG captures to identify traffic differences."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from netrix.core.conversations import build_conversations
from netrix.core.packet_record import CaptureSession, PacketRecord


@dataclass(frozen=True, slots=True)
class ProtocolDelta:
    protocol: str
    count_a: int
    count_b: int
    bytes_a: int
    bytes_b: int

    @property
    def packet_delta(self) -> int:
        return self.count_b - self.count_a

    @property
    def byte_delta(self) -> int:
        return self.bytes_b - self.bytes_a


@dataclass(frozen=True, slots=True)
class HostDelta:
    host: str
    packets_a: int
    packets_b: int
    bytes_a: int
    bytes_b: int
    status: str  # "Only in A", "Only in B", "Both"

    @property
    def packet_delta(self) -> int:
        return self.packets_b - self.packets_a


@dataclass(frozen=True, slots=True)
class ConversationDelta:
    key: str
    protocol: str
    endpoint_a: str
    endpoint_b: str
    packets_a: int
    packets_b: int
    bytes_a: int
    bytes_b: int
    status: str  # "Only in A", "Only in B", "Both"


@dataclass(slots=True)
class CaptureComparison:
    name_a: str
    name_b: str
    packets_a: int
    packets_b: int
    bytes_a: int
    bytes_b: int
    duration_a: float | None
    duration_b: float | None
    protocol_deltas: list[ProtocolDelta] = field(default_factory=list)
    host_deltas: list[HostDelta] = field(default_factory=list)
    conversation_deltas: list[ConversationDelta] = field(default_factory=list)
    ports_only_in_a: list[int] = field(default_factory=list)
    ports_only_in_b: list[int] = field(default_factory=list)

    @property
    def packet_delta(self) -> int:
        return self.packets_b - self.packets_a

    @property
    def byte_delta(self) -> int:
        return self.bytes_b - self.bytes_a


def _aggregate_hosts(records: list[PacketRecord]) -> tuple[Counter[str], Counter[str]]:
    pkts: Counter[str] = Counter()
    byt: Counter[str] = Counter()
    for r in records:
        for host in {
            r.source_ip or r.source_mac,
            r.destination_ip or r.destination_mac,
        }:
            if host:
                pkts[host] += 1
                byt[host] += r.length
    return pkts, byt


def _aggregate_protocols(
    records: list[PacketRecord],
) -> tuple[Counter[str], Counter[str]]:
    pkts: Counter[str] = Counter()
    byt: Counter[str] = Counter()
    for r in records:
        pkts[r.protocol] += 1
        byt[r.protocol] += r.length
    return pkts, byt


def compare_captures(
    session_a: CaptureSession, session_b: CaptureSession
) -> CaptureComparison:
    """Compute a structured comparison between ``session_a`` (baseline) and ``session_b``."""
    proto_pkts_a, proto_bytes_a = _aggregate_protocols(session_a.records)
    proto_pkts_b, proto_bytes_b = _aggregate_protocols(session_b.records)
    all_protos = sorted(set(proto_pkts_a) | set(proto_pkts_b))
    protocol_deltas = [
        ProtocolDelta(
            protocol=p,
            count_a=proto_pkts_a[p],
            count_b=proto_pkts_b[p],
            bytes_a=proto_bytes_a[p],
            bytes_b=proto_bytes_b[p],
        )
        for p in all_protos
    ]
    protocol_deltas.sort(key=lambda d: (-abs(d.packet_delta), d.protocol))

    host_pkts_a, host_bytes_a = _aggregate_hosts(session_a.records)
    host_pkts_b, host_bytes_b = _aggregate_hosts(session_b.records)
    all_hosts = sorted(set(host_pkts_a) | set(host_pkts_b))
    host_deltas: list[HostDelta] = []
    for h in all_hosts:
        pa, pb = host_pkts_a[h], host_pkts_b[h]
        status = "Both" if (pa > 0 and pb > 0) else ("Only in A" if pa > 0 else "Only in B")
        host_deltas.append(
            HostDelta(
                host=h,
                packets_a=pa,
                packets_b=pb,
                bytes_a=host_bytes_a[h],
                bytes_b=host_bytes_b[h],
                status=status,
            )
        )
    host_deltas.sort(key=lambda d: (-abs(d.packet_delta), d.host))

    convs_a = {c.key: c for c in build_conversations(session_a.records)}
    convs_b = {c.key: c for c in build_conversations(session_b.records)}
    conv_deltas: list[ConversationDelta] = []
    for key in sorted(set(convs_a) | set(convs_b)):
        ca = convs_a.get(key)
        cb = convs_b.get(key)
        ref = cb or ca
        assert ref is not None
        status = "Both" if (ca and cb) else ("Only in A" if ca else "Only in B")
        conv_deltas.append(
            ConversationDelta(
                key=key,
                protocol=ref.protocol,
                endpoint_a=ref.endpoint_a.display,
                endpoint_b=ref.endpoint_b.display,
                packets_a=ca.total_packets if ca else 0,
                packets_b=cb.total_packets if cb else 0,
                bytes_a=ca.total_bytes if ca else 0,
                bytes_b=cb.total_bytes if cb else 0,
                status=status,
            )
        )
    conv_deltas.sort(key=lambda d: (-abs(d.packets_b - d.packets_a), d.key))

    ports_a = {
        r.destination_port for r in session_a.records if r.destination_port is not None
    }
    ports_b = {
        r.destination_port for r in session_b.records if r.destination_port is not None
    }

    return CaptureComparison(
        name_a=session_a.file_name,
        name_b=session_b.file_name,
        packets_a=session_a.packet_count,
        packets_b=session_b.packet_count,
        bytes_a=session_a.total_bytes,
        bytes_b=session_b.total_bytes,
        duration_a=session_a.duration,
        duration_b=session_b.duration,
        protocol_deltas=protocol_deltas,
        host_deltas=host_deltas,
        conversation_deltas=conv_deltas,
        ports_only_in_a=sorted(ports_a - ports_b),
        ports_only_in_b=sorted(ports_b - ports_a),
    )

"""Extended protocol insights: ARP, DHCP, VLAN, IPv6, HTTP, and TLS metadata."""

from __future__ import annotations

import struct
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from scapy.layers.inet import TCP
from scapy.packet import Raw

from netrix.core.packet_parser import dissect_raw
from netrix.core.packet_record import PacketRecord

_TLS_VERSIONS: dict[int, str] = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

_TLS_HANDSHAKE_TYPES: dict[int, str] = {
    1: "ClientHello",
    2: "ServerHello",
    11: "Certificate",
    12: "ServerKeyExchange",
    14: "ServerHelloDone",
    16: "ClientKeyExchange",
    20: "Finished",
}


@dataclass(frozen=True, slots=True)
class TlsHandshakeInfo:
    packet_number: int
    source: str
    destination: str
    record_version: str
    handshake_type: str
    sni: str | None = None


@dataclass(frozen=True, slots=True)
class HttpSummaryRow:
    packet_number: int
    source: str
    destination: str
    method: str
    host: str
    uri: str
    status: int | None


@dataclass(frozen=True, slots=True)
class ArpEntry:
    packet_number: int
    operation: str
    sender_mac: str
    sender_ip: str
    target_ip: str


@dataclass(frozen=True, slots=True)
class DhcpEvent:
    packet_number: int
    message_type: str
    client_mac: str
    hostname: str


@dataclass(slots=True)
class ProtocolInsights:
    # VLAN
    vlan_counts: list[tuple[int, int]] = field(default_factory=list)
    # IPv6
    ipv6_packets: int = 0
    ipv6_bytes: int = 0
    ipv6_protocols: list[tuple[str, int]] = field(default_factory=list)
    # ARP
    arp_entries: list[ArpEntry] = field(default_factory=list)
    # DHCP
    dhcp_events: list[DhcpEvent] = field(default_factory=list)
    # HTTP
    http_transactions: list[HttpSummaryRow] = field(default_factory=list)
    # TLS
    tls_handshakes: list[TlsHandshakeInfo] = field(default_factory=list)


def _extract_sni_from_client_hello(handshake_body: bytes) -> str | None:
    """Safely parse SNI extension from a TLS ClientHello body without throwing."""
    try:
        if len(handshake_body) < 38:
            return None
        # 2 bytes version + 32 bytes random
        offset = 34
        session_id_len = handshake_body[offset]
        offset += 1 + session_id_len
        if offset + 2 > len(handshake_body):
            return None
        cipher_suites_len = struct.unpack(">H", handshake_body[offset : offset + 2])[0]
        offset += 2 + cipher_suites_len
        if offset + 1 > len(handshake_body):
            return None
        comp_len = handshake_body[offset]
        offset += 1 + comp_len
        if offset + 2 > len(handshake_body):
            return None
        ext_total_len = struct.unpack(">H", handshake_body[offset : offset + 2])[0]
        offset += 2
        end = min(len(handshake_body), offset + ext_total_len)
        while offset + 4 <= end:
            ext_type, ext_len = struct.unpack(">HH", handshake_body[offset : offset + 4])
            offset += 4
            if ext_type == 0 and offset + ext_len <= end and ext_len >= 5:
                # server_name extension
                sni_list_len = struct.unpack(">H", handshake_body[offset : offset + 2])[0]
                pos = offset + 2
                list_end = min(offset + ext_len, pos + sni_list_len)
                if pos + 3 <= list_end:
                    name_type = handshake_body[pos]
                    name_len = struct.unpack(">H", handshake_body[pos + 1 : pos + 3])[0]
                    if name_type == 0 and pos + 3 + name_len <= list_end:
                        return handshake_body[pos + 3 : pos + 3 + name_len].decode(
                            "ascii", errors="ignore"
                        )
            offset += ext_len
    except Exception:
        return None
    return None


def _inspect_tls_record(record: PacketRecord) -> TlsHandshakeInfo | None:
    if record.transport != "TCP" or not record.raw_bytes:
        return None
    if record.destination_port not in (443, 8443, 993, 995, 465) and record.source_port not in (443, 8443, 993, 995, 465):
        return None
    packet = dissect_raw(record.raw_bytes, record.link_type)
    if packet is None or not packet.haslayer(TCP):
        return None
    tcp_layer = packet.getlayer(TCP)
    if tcp_layer is None or not isinstance(tcp_layer.payload, Raw):
        return None
    payload = bytes(tcp_layer.payload.load)
    if len(payload) < 9:
        return None
    # TLS Handshake content type = 22 (0x16)
    if payload[0] != 0x16:
        return None
    version = struct.unpack(">H", payload[1:3])[0]
    if version not in _TLS_VERSIONS:
        return None
    hs_type = payload[5]
    hs_name = _TLS_HANDSHAKE_TYPES.get(hs_type, f"Handshake({hs_type})")
    sni = _extract_sni_from_client_hello(payload[9:]) if hs_type == 1 else None
    return TlsHandshakeInfo(
        packet_number=record.number,
        source=record.display_source,
        destination=record.display_destination,
        record_version=_TLS_VERSIONS[version],
        handshake_type=hs_name,
        sni=sni,
    )


def analyze_protocol_insights(records: Sequence[PacketRecord]) -> ProtocolInsights:
    """Extract VLAN, IPv6, ARP, DHCP, HTTP, and TLS metadata from ``records``."""
    insights = ProtocolInsights()
    vlan_counter: Counter[int] = Counter()
    ipv6_proto_counter: Counter[str] = Counter()

    for rec in records:
        if rec.vlan_id is not None:
            vlan_counter[rec.vlan_id] += 1

        if rec.network_protocol == "IPv6":
            insights.ipv6_packets += 1
            insights.ipv6_bytes += rec.length
            ipv6_proto_counter[rec.protocol] += 1

        if rec.protocol == "ARP":
            op_name = "Request" if rec.arp_op == 1 else ("Reply" if rec.arp_op == 2 else f"Op {rec.arp_op}")
            insights.arp_entries.append(
                ArpEntry(
                    packet_number=rec.number,
                    operation=op_name,
                    sender_mac=rec.source_mac or "—",
                    sender_ip=rec.source_ip or "—",
                    target_ip=rec.destination_ip or "—",
                )
            )

        if rec.protocol == "DHCP" or rec.dhcp_message_type:
            insights.dhcp_events.append(
                DhcpEvent(
                    packet_number=rec.number,
                    message_type=rec.dhcp_message_type or "DHCP",
                    client_mac=rec.source_mac or "—",
                    hostname=rec.dhcp_hostname or "—",
                )
            )

        if rec.protocol == "HTTP" and (rec.http_method or rec.http_status is not None):
            insights.http_transactions.append(
                HttpSummaryRow(
                    packet_number=rec.number,
                    source=rec.display_source,
                    destination=rec.display_destination,
                    method=rec.http_method or "RESPONSE",
                    host=rec.http_host or "—",
                    uri=rec.http_uri or "—",
                    status=rec.http_status,
                )
            )

        tls_info = _inspect_tls_record(rec)
        if tls_info is not None:
            insights.tls_handshakes.append(tls_info)

    insights.vlan_counts = sorted(vlan_counter.items())
    insights.ipv6_protocols = ipv6_proto_counter.most_common()
    return insights

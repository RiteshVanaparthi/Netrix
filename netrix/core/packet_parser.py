"""Scapy-backed capture parser.

This module is the only place that depends on Scapy dissection details. It
normalizes packets into :class:`PacketRecord` values and can rebuild a protocol
layer tree from retained bytes when the inspector requests it.
"""

from __future__ import annotations

import math
import struct
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from scapy.config import conf
from scapy.layers.dhcp import DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, _ICMPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import NoPayload, Packet, Raw
from scapy.utils import PcapReader

from netrix.core.formatting import format_iso_utc, safe_text
from netrix.core.packet_record import CaptureSession, LayerSummary, PacketRecord
from netrix.core.protocol_classifier import (
    HttpMetadata,
    classify_protocol,
    detect_http,
    dhcp_message_type_name,
    dns_rcode_name,
    dns_type_name,
    ether_type_name,
    icmp_type_name,
    tcp_flags_names,
)

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

ProgressCallback = Callable[[int, str], None]
CancelCallback = Callable[[], bool]

MAX_WARNINGS = 6
MAX_FIELD_COUNT = 200


class CaptureError(RuntimeError):
    """Raised for unreadable, unsupported or malformed capture files."""


class CaptureCancelled(RuntimeError):
    """Raised when the caller cancels a long parse."""


def validate_capture_file(path: str | Path) -> Path:
    """Validate existence and capture-file magic before parsing."""
    candidate = Path(path).expanduser()
    if not candidate.exists():
        raise CaptureError(f"File not found:\n{candidate}")
    if not candidate.is_file():
        raise CaptureError(f"The selected path is not a file:\n{candidate}")
    try:
        size = candidate.stat().st_size
        with candidate.open("rb") as handle:
            header = handle.read(8)
    except OSError as exc:
        raise CaptureError(f"Could not read the capture file:\n{exc}") from exc
    if size == 0:
        raise CaptureError("The selected file is empty.")
    if len(header) < 4:
        raise CaptureError("The selected file is too small to be a capture file.")
    magic = header[:4]
    if magic not in PCAP_MAGICS and magic != PCAPNG_MAGIC:
        raise CaptureError(
            "This is not a recognized PCAP or PCAPNG file.\n"
            "Netrix validates the capture header before parsing."
        )
    return candidate


_PCAP_ENDIAN = {
    b"\xd4\xc3\xb2\xa1": "<",
    b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<",
    b"\xa1\xb2\x3c\x4d": ">",
}


def _pcap_is_truncated(handle: Any, size: int, magic: bytes) -> bool:
    """Check PCAP record framing without loading the whole file into memory."""
    endian = _PCAP_ENDIAN.get(magic)
    if endian is None:
        return False
    offset = 24  # Standard PCAP global header.
    while offset + 16 <= size:
        handle.seek(offset + 8)
        raw = handle.read(4)
        if len(raw) != 4:
            return True
        captured_length = struct.unpack(f"{endian}I", raw)[0]
        if captured_length > size:
            return True
        next_offset = offset + 16 + captured_length
        if next_offset > size:
            return True
        offset = next_offset
    return offset != size


def _pcapng_is_truncated(handle: Any, size: int) -> bool:
    """Walk PCAPNG block lengths so an incomplete final block is reported."""
    offset = 0
    endian = "<"
    first_block = True
    while offset + 12 <= size:
        handle.seek(offset)
        header = handle.read(8)
        if len(header) != 8:
            return True
        block_type = struct.unpack(f"{endian}I", header[:4])[0]
        if block_type == 0x0A0D0D0A:
            bom = handle.read(4)
            if len(bom) != 4:
                return True
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                return True
            length_bytes = header[4:8]
        elif first_block:
            # A PCAPNG file must start with a Section Header Block.
            return True
        else:
            length_bytes = header[4:8]
        first_block = False
        total_length = struct.unpack(f"{endian}I", length_bytes)[0]
        if total_length < 12 or total_length % 4 != 0:
            return True
        if offset + total_length > size:
            return True
        offset += total_length
    return offset != size


def _file_is_truncated(path: Path, size: int) -> bool:
    """Return True when packet/block framing runs past the end of the file."""
    try:
        with path.open("rb") as handle:
            magic = handle.read(4)
            if magic == PCAPNG_MAGIC:
                return _pcapng_is_truncated(handle, size)
            if magic in _PCAP_ENDIAN:
                return _pcap_is_truncated(handle, size, magic)
    except OSError:
        return False
    return False


def _finite_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return result if math.isfinite(result) else None


def _payload_length(layer: Packet) -> int:
    try:
        return len(bytes(layer.payload))
    except Exception:
        return 0


def _decode_dns_name(value: Any) -> str:
    if value is None:
        return "\u2014"
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-8", errors="replace")
        except Exception:
            return "<unreadable>"
    else:
        text = str(value)
    text = text.rstrip(".")
    return safe_text(text, max_length=120)


def _dns_rr_text(record: DNSRR) -> str:
    rtype = dns_type_name(getattr(record, "type", None))
    rdata = getattr(record, "rdata", None)
    if isinstance(rdata, (bytes, bytearray)):
        try:
            rdata = bytes(rdata).decode("utf-8", errors="replace")
        except Exception:
            rdata = "<bytes>"
    return safe_text(f"{rtype} {rdata}", max_length=100)


def _dns_lookup(layer: DNS) -> tuple[str | None, int | None, str | None, int | None]:
    query_name: str | None = None
    query_type: int | None = None
    answer_text: str | None = None
    rcode: int | None = None
    try:
        rcode = int(layer.rcode) if getattr(layer, "rcode", None) is not None else None
    except Exception:
        rcode = None
    try:
        questions = layer.qd
        if questions:
            first = questions[0]
            query_name = _decode_dns_name(getattr(first, "qname", None))
            raw_type = getattr(first, "qtype", None)
            query_type = int(raw_type) if raw_type is not None else None
    except Exception:
        pass
    try:
        answers = layer.an
        if answers:
            answer_text = "; ".join(_dns_rr_text(answer) for answer in answers[:3])
    except Exception:
        pass
    return query_name, query_type, answer_text, rcode


def _dns_summary(layer: DNS) -> str:
    query_name, query_type, answer_text, rcode = _dns_lookup(layer)
    qtype = dns_type_name(query_type)
    name = query_name or "\u2014"
    is_response = bool(getattr(layer, "qr", 0))
    if is_response and not query_name and not answer_text:
        return f"DNS response ({dns_rcode_name(rcode)})"
    if is_response:
        status = dns_rcode_name(rcode) if rcode not in (None, 0) else "Response"
        summary = f"{status}: {qtype} {name}"
        if answer_text:
            summary += f" \u2192 {answer_text}"
        return summary
    identifier = getattr(layer, "id", None)
    prefix = f"0x{int(identifier):04x} " if isinstance(identifier, int) else ""
    return f"Standard query {prefix}{qtype} {name}"


def _dns_metadata(
    layer: DNS,
) -> tuple[str | None, int | None, bool | None, int | None, tuple[str, ...], int | None]:
    """Extract compact DNS fields used by correlation and display filters."""
    query_name, query_type, _answer_text, rcode = _dns_lookup(layer)
    answers: list[str] = []
    try:
        records = layer.an
        if records:
            answers = [_dns_rr_text(answer) for answer in records[:8]]
    except Exception:
        answers = []
    is_response = bool(getattr(layer, "qr", 0))
    try:
        transaction_id = int(layer.id) if getattr(layer, "id", None) is not None else None
    except Exception:
        transaction_id = None
    return query_name, query_type, is_response, rcode, tuple(answers), transaction_id


def _dhcp_lookup(
    layer: DHCP,
) -> tuple[str | None, int | None, str | None, str | None]:
    """Return (label, message_type, hostname, requested_address)."""
    message_type: int | None = None
    hostname: str | None = None
    requested: str | None = None
    for option in getattr(layer, "options", ()) or ():
        try:
            name, value = option[0], option[1]
        except (TypeError, IndexError):
            continue
        if name == "message-type":
            try:
                message_type = int(value[0] if isinstance(value, (bytes, bytearray)) else value)
            except (TypeError, ValueError, IndexError):
                continue
        elif name == "hostname":
            try:
                hostname = safe_text(
                    value.decode("utf-8", errors="replace")
                    if isinstance(value, (bytes, bytearray))
                    else value,
                    max_length=80,
                )
            except Exception:
                hostname = None
        elif name in {"requested_addr", "server_id"}:
            if name == "requested_addr":
                requested = str(value)
    label = dhcp_message_type_name(message_type) if message_type is not None else None
    return label, message_type, hostname, requested


def _dhcp_summary(layer: DHCP) -> str:
    label, message_type, hostname, requested = _dhcp_lookup(layer)
    if label is None:
        return "DHCP"
    summary = f"DHCP {label}"
    if hostname:
        summary += f" ({hostname})"
    if requested:
        summary += f" requested {requested}"
    return summary


def _iter_layers(packet: Packet):
    """Yield instantiated layers (Scapy's Packet.layers() yields classes)."""
    current: Packet | None = packet
    count = 0
    while current is not None and not isinstance(current, NoPayload) and count < 64:
        yield current
        count += 1
        try:
            current = current.payload
        except Exception:
            break


def _find_icmpv6(packet: Packet) -> Packet | None:
    for layer in _iter_layers(packet):
        if isinstance(layer, _ICMPv6):
            return layer
    return None


def _parse_tcp_dns(tcp: TCP) -> DNS | None:
    try:
        payload = bytes(tcp.payload)
    except Exception:
        return None
    if len(payload) < 14:
        return None
    try:
        declared = int.from_bytes(payload[:2], "big")
        body = payload[2 : 2 + declared] if declared else payload[2:]
        return DNS(body)
    except Exception:
        return None


def _tcp_info(tcp: TCP) -> str:
    flags = int(getattr(tcp, "flags", 0) or 0)
    payload_len = _payload_length(tcp)
    sport = getattr(tcp, "sport", None)
    dport = getattr(tcp, "dport", None)
    seq = getattr(tcp, "seq", 0)
    ack = getattr(tcp, "ack", 0)
    window = getattr(tcp, "window", None)
    parts = [f"{sport} \u2192 {dport}", f"[{tcp_flags_names(flags)}]"]
    if seq:
        parts.append(f"Seq={seq}")
    if ack:
        parts.append(f"Ack={ack}")
    if window is not None:
        parts.append(f"Win={window}")
    parts.append(f"Len={payload_len}")
    return " ".join(str(part) for part in parts)


def _udp_info(udp: UDP) -> str:
    payload_len = _payload_length(udp)
    return f"{getattr(udp, 'sport', '?')} \u2192 {getattr(udp, 'dport', '?')} Len={payload_len}"


def _icmp_info(icmp: Packet) -> str:
    icmp_type = getattr(icmp, "type", None)
    code = getattr(icmp, "code", None)
    name = icmp_type_name(icmp_type, ipv6=isinstance(icmp, _ICMPv6))
    try:
        if icmp_type in (0, 8, 128, 129):
            identifier = getattr(icmp, "id", None)
            sequence = getattr(icmp, "seq", None)
            suffix = ""
            if identifier is not None:
                suffix += f" id={identifier}"
            if sequence is not None:
                suffix += f" seq={sequence}"
            return f"{name}{suffix}"
        if code is not None:
            return f"{name} (code {code})"
    except Exception:
        pass
    return name


def _arp_info(arp: ARP) -> str:
    try:
        operation = int(getattr(arp, "op", 0) or 0)
        sender_ip = getattr(arp, "psrc", "\u2014")
        target_ip = getattr(arp, "pdst", "\u2014")
        sender_mac = getattr(arp, "hwsrc", "\u2014")
        if operation == 1:
            return f"Who has {target_ip}? Tell {sender_ip}"
        if operation == 2:
            return f"{sender_ip} is at {sender_mac}"
        return f"ARP operation {operation}: {sender_ip} \u2192 {target_ip}"
    except Exception:
        return "Address Resolution Protocol"


def _fallback_info(packet: Packet, ether: Ether | None) -> str:
    if ether is not None:
        eth_type = getattr(ether, "type", None)
        label = ether_type_name(eth_type)
        size = len(bytes(packet))
        return f"{label}, {size} bytes"
    return f"{packet.__class__.__name__}, {len(bytes(packet))} bytes"


class PacketParser:
    """Convert Scapy packets into normalized records and layer trees."""

    def parse_packet(
        self,
        packet: Packet,
        *,
        number: int,
        link_type: int | None = None,
    ) -> PacketRecord:
        raw = bytes(packet)
        timestamp = _finite_float(getattr(packet, "time", None))
        ether = packet.getlayer(Ether)
        arp = packet.getlayer(ARP)
        ip = packet.getlayer(IP)
        ipv6 = packet.getlayer(IPv6)
        tcp = packet.getlayer(TCP)
        udp = packet.getlayer(UDP)
        icmp = packet.getlayer(ICMP)
        icmp6 = _find_icmpv6(packet)
        dot1q = packet.getlayer(Dot1Q)
        dhcp = packet.getlayer(DHCP)

        source_mac = str(ether.src) if ether is not None else None
        destination_mac = str(ether.dst) if ether is not None else None
        source_ip = destination_ip = None
        source_port = destination_port = None
        transport: str | None = None
        dns_layer: DNS | None = None
        http: HttpMetadata | None = None
        vlan_id = int(dot1q.vlan) if dot1q is not None else None
        dhcp_label = dhcp_hostname = None
        dhcp_type = None
        if dhcp is not None:
            dhcp_label, dhcp_type, dhcp_hostname, _requested = _dhcp_lookup(dhcp)

        if ip is not None:
            source_ip = str(ip.src)
            destination_ip = str(ip.dst)
            network_protocol = "IPv4"
        elif ipv6 is not None:
            source_ip = str(ipv6.src)
            destination_ip = str(ipv6.dst)
            network_protocol = "IPv6"
        elif arp is not None:
            source_ip = str(arp.psrc) if getattr(arp, "psrc", None) else None
            destination_ip = str(arp.pdst) if getattr(arp, "pdst", None) else None
            network_protocol = "ARP"
        else:
            network_protocol = "Other"

        if tcp is not None:
            transport = "TCP"
            source_port = int(tcp.sport) if tcp.sport is not None else None
            destination_port = int(tcp.dport) if tcp.dport is not None else None
            dns_layer = packet.getlayer(DNS)
            if dns_layer is None and 53 in (source_port, destination_port):
                dns_layer = _parse_tcp_dns(tcp)
            if dns_layer is None:
                try:
                    http = detect_http(bytes(tcp.payload))
                except Exception:
                    http = None
        elif udp is not None:
            transport = "UDP"
            source_port = int(udp.sport) if udp.sport is not None else None
            destination_port = int(udp.dport) if udp.dport is not None else None
            dns_layer = packet.getlayer(DNS)
        elif icmp is not None:
            transport = "ICMP"
        elif icmp6 is not None:
            transport = "ICMPv6"
        elif ip is not None and int(getattr(ip, "proto", 0) or 0) == 2:
            transport = "IGMP"
        elif ipv6 is not None and int(getattr(ipv6, "nh", 0) or 0) == 58:
            transport = "ICMPv6"

        protocol = classify_protocol(
            network_protocol=network_protocol,
            transport=transport,
            source_port=source_port,
            destination_port=destination_port,
            has_dns=dns_layer is not None,
            has_http=http is not None,
            has_dhcp=dhcp is not None,
        )

        if http is not None:
            info = http.summary()
        elif dns_layer is not None:
            info = _dns_summary(dns_layer)
        elif dhcp is not None:
            info = _dhcp_summary(dhcp)
        elif tcp is not None:
            info = _tcp_info(tcp)
        elif udp is not None:
            info = _udp_info(udp)
        elif icmp is not None:
            info = _icmp_info(icmp)
        elif icmp6 is not None:
            info = _icmp_info(icmp6)
        elif arp is not None:
            info = _arp_info(arp)
        else:
            info = _fallback_info(packet, ether)

        if ip is not None:
            try:
                fragment = bool(getattr(ip, "flags", None) and ip.flags.MF) or int(
                    getattr(ip, "frag", 0) or 0
                ) > 0
            except Exception:
                fragment = False
            if fragment:
                offset = getattr(ip, "frag", 0) or 0
                info = f"[IPv4 fragment offset={offset}] {info}"
        if network_protocol == "Other" and ether is not None:
            info = f"{ether_type_name(getattr(ether, 'type', None))}, {len(raw)} bytes"
        if transport is None and network_protocol in {"IPv4", "IPv6"}:
            proto = getattr(ip, "proto", None) if ip is not None else getattr(ipv6, "nh", None)
            info = f"{network_protocol} packet (next protocol {proto}), {len(raw)} bytes"
        if not raw:
            info = "Empty frame (0 bytes)"
        if vlan_id is not None:
            info = f"VLAN {vlan_id}: {info}"

        tcp_flags = tcp_seq = tcp_ack = tcp_window = None
        tcp_payload_length = 0
        if tcp is not None:
            try:
                tcp_flags = int(getattr(tcp, "flags", 0) or 0)
            except (TypeError, ValueError):
                tcp_flags = None
            try:
                tcp_seq = int(tcp.seq) if getattr(tcp, "seq", None) is not None else None
            except (TypeError, ValueError):
                tcp_seq = None
            try:
                tcp_ack = int(tcp.ack) if getattr(tcp, "ack", None) is not None else None
            except (TypeError, ValueError):
                tcp_ack = None
            try:
                tcp_window = (
                    int(tcp.window) if getattr(tcp, "window", None) is not None else None
                )
            except (TypeError, ValueError):
                tcp_window = None
            tcp_payload_length = _payload_length(tcp)

        dns_query = dns_query_type = dns_is_response = dns_rcode = None
        dns_answers: tuple[str, ...] = ()
        dns_transaction_id = None
        if dns_layer is not None:
            (
                dns_query,
                dns_query_type,
                dns_is_response,
                dns_rcode,
                dns_answers,
                dns_transaction_id,
            ) = _dns_metadata(dns_layer)

        http_method = http_host = http_uri = None
        http_status = None
        if http is not None:
            http_method = http.method
            http_host = http.header("host")
            http_uri = http.target
            http_status = http.status_code

        arp_op = None
        if arp is not None:
            try:
                arp_op = int(arp.op)
            except (TypeError, ValueError):
                arp_op = None

        wire_length = getattr(packet, "wirelen", None)
        try:
            length = int(wire_length) if wire_length is not None else len(raw)
        except (TypeError, ValueError):
            length = len(raw)
        if length <= 0:
            length = len(raw)

        if link_type is None:
            link_type = self._infer_link_type(packet)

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
            captured_length=len(raw),
            info=safe_text(info, max_length=200),
            raw_bytes=raw,
            link_type=link_type,
            tcp_flags=tcp_flags,
            tcp_seq=tcp_seq,
            tcp_ack=tcp_ack,
            tcp_window=tcp_window,
            tcp_payload_length=tcp_payload_length,
            vlan_id=vlan_id,
            arp_op=arp_op,
            dns_query=dns_query,
            dns_query_type=dns_query_type,
            dns_is_response=dns_is_response,
            dns_rcode=dns_rcode,
            dns_answers=dns_answers,
            dns_transaction_id=dns_transaction_id,
            http_method=http_method,
            http_host=http_host,
            http_uri=http_uri,
            http_status=http_status,
            dhcp_message_type=dhcp_label,
            dhcp_hostname=dhcp_hostname,
        )

    @staticmethod
    def _infer_link_type(packet: Packet) -> int:
        if isinstance(packet, Ether):
            return 1
        if isinstance(packet, (IP, IPv6)):
            return 101
        name = packet.__class__.__name__
        if name == "CookedLinux":
            return 113
        return 1

    def tcp_payload(self, record: PacketRecord) -> bytes:
        """Return the TCP payload for a record, rebuilding the packet lazily.

        The original capture bytes are retained; no payload is stored a second
        time for the whole capture.
        """
        if record.transport != "TCP" or not record.raw_bytes:
            return b""
        packet = self._rebuild_packet(record)
        if packet is None:
            return b""
        tcp = packet.getlayer(TCP)
        if tcp is None:
            return b""
        try:
            payload = tcp.payload
            if isinstance(payload, NoPayload):
                return b""
            return bytes(payload)
        except Exception:
            return b""

    # ------------------------------------------------------------------
    # Inspector details
    # ------------------------------------------------------------------
    def describe(self, record: PacketRecord) -> tuple[LayerSummary, ...]:
        frame_fields: list[tuple[str, str]] = [
            ("Packet number", str(record.number)),
            ("Timestamp (UTC)", format_iso_utc(record.timestamp) or "Not available"),
            ("Captured length", f"{record.captured_length:,} bytes"),
            ("Wire length", f"{record.length:,} bytes"),
            ("Link type", self._link_type_label(record.link_type)),
        ]
        summaries: list[LayerSummary] = [LayerSummary("Frame", tuple(frame_fields))]

        packet = self._rebuild_packet(record)
        if packet is None:
            if record.raw_bytes:
                summaries.append(
                    LayerSummary(
                        "Raw bytes",
                        (("Length", f"{len(record.raw_bytes):,} bytes"),),
                    )
                )
            return tuple(summaries)

        http: HttpMetadata | None = None
        dns_extra: DNS | None = None
        tcp = packet.getlayer(TCP)
        if tcp is not None:
            dns_layer = packet.getlayer(DNS)
            if dns_layer is None and 53 in (tcp.sport, tcp.dport):
                dns_extra = _parse_tcp_dns(tcp)
            if dns_layer is None and dns_extra is None:
                try:
                    http = detect_http(bytes(tcp.payload))
                except Exception:
                    http = None

        field_count = len(frame_fields)
        for layer in _iter_layers(packet):
            if len(summaries) >= 40 or field_count >= MAX_FIELD_COUNT:
                break
            name = layer.__class__.__name__
            is_tcp = isinstance(layer, TCP)
            is_raw = isinstance(layer, Raw) or name == "Padding"
            if is_raw and (http is not None or dns_extra is not None):
                continue
            fields = self._fields_for_layer(layer)
            field_count += len(fields)
            summaries.append(LayerSummary(name, tuple(fields)))
            if is_tcp and http is not None:
                summaries.append(LayerSummary("HTTP", self._http_fields(http)))
            if is_tcp and dns_extra is not None:
                summaries.append(LayerSummary("DNS", self._dns_fields(dns_extra)))
        return tuple(summaries)

    def _rebuild_packet(self, record: PacketRecord) -> Packet | None:
        return dissect_raw(record.raw_bytes, record.link_type)

    @staticmethod
    def _link_type_label(link_type: int) -> str:
        names = {
            0: "BSD loopback",
            1: "Ethernet",
            101: "Raw IP",
            105: "IEEE 802.11",
            113: "Linux cooked",
            276: "Linux cooked v2",
        }
        return names.get(link_type, f"Link type {link_type}")

    def _fields_for_layer(self, layer: Packet) -> list[tuple[str, str]]:
        if isinstance(layer, Ether):
            return self._ether_fields(layer)
        if isinstance(layer, IP):
            return self._ip_fields(layer)
        if isinstance(layer, IPv6):
            return self._ipv6_fields(layer)
        if isinstance(layer, ARP):
            return self._arp_fields(layer)
        if isinstance(layer, TCP):
            return self._tcp_fields(layer)
        if isinstance(layer, UDP):
            return self._udp_fields(layer)
        if isinstance(layer, ICMP) or isinstance(layer, _ICMPv6):
            return self._icmp_fields(layer)
        if isinstance(layer, DNS):
            return self._dns_fields(layer)
        if isinstance(layer, Raw) or layer.__class__.__name__ == "Padding":
            content = bytes(layer)
            return [
                ("Length", f"{len(content):,} bytes"),
                ("Preview", f"{content[:16].hex(' ')}{' \u2026' if len(content) > 16 else ''}"),
            ]
        return self._generic_fields(layer)

    @staticmethod
    def _ether_fields(layer: Ether) -> list[tuple[str, str]]:
        return [
            ("Destination", str(layer.dst)),
            ("Source", str(layer.src)),
            ("Type", f"0x{int(layer.type):04x} ({ether_type_name(layer.type)})"),
        ]

    @staticmethod
    def _ip_fields(layer: IP) -> list[tuple[str, str]]:
        proto_names = {
            1: "ICMP",
            2: "IGMP",
            6: "TCP",
            17: "UDP",
            47: "GRE",
            50: "ESP",
            51: "AH",
            58: "ICMPv6",
        }
        proto = int(layer.proto or 0)
        fields = [
            ("Version", str(layer.version)),
            ("Header length", f"{int(layer.ihl or 5) * 4} bytes"),
            ("Type of service", f"0x{int(layer.tos or 0):02x}"),
            ("Total length", f"{int(layer.len or 0):,} bytes"),
            ("Identification", f"0x{int(layer.id or 0):04x}"),
            ("Flags", str(layer.flags)),
            ("Fragment offset", str(layer.frag)),
            ("Time to live", str(layer.ttl)),
            ("Protocol", f"{proto} ({proto_names.get(proto, 'unknown')})"),
            ("Header checksum", f"0x{int(layer.chksum or 0):04x}"),
            ("Source", str(layer.src)),
            ("Destination", str(layer.dst)),
        ]
        if getattr(layer, "options", None):
            fields.append(("Options", safe_text(layer.options)))
        return fields

    @staticmethod
    def _ipv6_fields(layer: IPv6) -> list[tuple[str, str]]:
        return [
            ("Version", str(layer.version)),
            ("Traffic class", f"0x{int(layer.tc or 0):02x}"),
            ("Flow label", str(layer.fl)),
            ("Payload length", f"{int(layer.plen or 0):,} bytes"),
            ("Next header", str(layer.nh)),
            ("Hop limit", str(layer.hlim)),
            ("Source", str(layer.src)),
            ("Destination", str(layer.dst)),
        ]

    @staticmethod
    def _arp_fields(layer: ARP) -> list[tuple[str, str]]:
        return [
            ("Hardware type", str(layer.hwtype)),
            ("Protocol type", f"0x{int(layer.ptype):04x}"),
            ("Hardware size", str(layer.hwlen)),
            ("Protocol size", str(layer.plen)),
            ("Operation", f"{layer.op} ({'request' if int(layer.op) == 1 else 'reply' if int(layer.op) == 2 else 'other'})"),
            ("Sender MAC", str(layer.hwsrc)),
            ("Sender IP", str(layer.psrc)),
            ("Target MAC", str(layer.hwdst)),
            ("Target IP", str(layer.pdst)),
        ]

    @staticmethod
    def _tcp_fields(layer: TCP) -> list[tuple[str, str]]:
        fields = [
            ("Source port", str(layer.sport)),
            ("Destination port", str(layer.dport)),
            ("Sequence number", str(layer.seq)),
            ("Acknowledgement", str(layer.ack)),
        ]
        if layer.dataofs is not None:
            fields.append(("Header length", f"{int(layer.dataofs) * 4} bytes"))
        flags_value = int(layer.flags or 0)
        fields.extend(
            [
                ("Flags", f"{tcp_flags_names(flags_value)} (0x{flags_value:03x})"),
                ("Window", str(layer.window)),
                ("Checksum", f"0x{int(layer.chksum or 0):04x}"),
                ("Urgent pointer", str(layer.urgptr)),
                ("Payload length", f"{_payload_length(layer):,} bytes"),
            ]
        )
        if getattr(layer, "options", None):
            fields.append(("Options", safe_text(layer.options, max_length=300)))
        return fields

    @staticmethod
    def _udp_fields(layer: UDP) -> list[tuple[str, str]]:
        return [
            ("Source port", str(layer.sport)),
            ("Destination port", str(layer.dport)),
            ("Length", f"{int(layer.len or 0):,} bytes"),
            ("Checksum", f"0x{int(layer.chksum or 0):04x}"),
            ("Payload length", f"{_payload_length(layer):,} bytes"),
        ]

    @staticmethod
    def _icmp_fields(layer: Packet) -> list[tuple[str, str]]:
        is_v6 = isinstance(layer, _ICMPv6)
        fields = [
            ("Type", str(getattr(layer, "type", "\u2014"))),
            ("Type name", icmp_type_name(getattr(layer, "type", None), ipv6=is_v6)),
            ("Code", str(getattr(layer, "code", "\u2014"))),
            ("Checksum", f"0x{int(getattr(layer, 'chksum', 0) or 0):04x}"),
        ]
        for attr, label in (("id", "Identifier"), ("seq", "Sequence")):
            value = getattr(layer, attr, None)
            if value is not None:
                fields.append((label, str(value)))
        fields.append(("Payload length", f"{_payload_length(layer):,} bytes"))
        return fields

    @staticmethod
    def _dns_fields(layer: DNS) -> list[tuple[str, str]]:
        query_name, query_type, answer_text, rcode = _dns_lookup(layer)
        fields = [
            ("Transaction ID", f"0x{int(layer.id or 0):04x}"),
            ("Response", "Yes" if getattr(layer, "qr", 0) else "No"),
            ("Opcode", str(getattr(layer, "opcode", 0))),
            ("RCODE", f"{getattr(layer, 'rcode', 0)} ({dns_rcode_name(rcode)})"),
            ("Questions", str(getattr(layer, "qdcount", 0) or 0)),
            ("Answers", str(getattr(layer, "ancount", 0) or 0)),
        ]
        if query_name:
            fields.append(("Query name", query_name))
            fields.append(("Query type", dns_type_name(query_type)))
        if answer_text:
            fields.append(("Answer", answer_text))
        return fields

    @staticmethod
    def _http_fields(http: HttpMetadata) -> list[tuple[str, str]]:
        fields: list[tuple[str, str]] = []
        if http.kind == "request":
            fields.extend(
                [
                    ("Request method", http.method or "\u2014"),
                    ("Request URI", http.target or "\u2014"),
                ]
            )
        else:
            fields.extend(
                [
                    ("Status code", str(http.status_code or "\u2014")),
                    ("Reason phrase", http.reason or "\u2014"),
                ]
            )
        fields.append(("HTTP version", http.version))
        wanted = (
            ("Host", "host"),
            ("User-Agent", "user-agent"),
            ("Server", "server"),
            ("Content-Type", "content-type"),
            ("Content-Length", "content-length"),
            ("Content-Encoding", "content-encoding"),
            ("Location", "location"),
        )
        for label, header_name in wanted:
            value = http.header(header_name)
            if value:
                fields.append((label, safe_text(value, max_length=240)))
        fields.append(("Header bytes", f"{http.header_length:,}"))
        fields.append(("Body bytes (not decoded)", f"{http.body_length:,}"))
        return fields

    def _generic_fields(self, layer: Packet) -> list[tuple[str, str]]:
        fields: list[tuple[str, str]] = []
        descriptors = getattr(layer, "fields_desc", []) or []
        for descriptor in descriptors[:24]:
            name = getattr(descriptor, "name", None)
            if not name or name == "payload":
                continue
            try:
                value = getattr(layer, name)
            except Exception:
                continue
            fields.append((safe_text(name), safe_text(value, max_length=140)))
        if not fields:
            try:
                fields.append(("Length", f"{len(bytes(layer)):,} bytes"))
            except Exception:
                fields.append(("Length", "\u2014"))
        return fields


def dissect_raw(raw_bytes: bytes, link_type: int = 1) -> Packet | None:
    """Rebuild a Scapy Packet from raw frame bytes and a link-layer type."""
    if not raw_bytes:
        return None
    try:
        layer_class = conf.l2types.get(link_type)
    except Exception:
        layer_class = None
    candidates = [layer_class] if layer_class is not None else []
    candidates.append(Raw)
    for candidate in candidates:
        try:
            return candidate(raw_bytes)
        except Exception:
            continue
    return None


def _infer_reader_link_type(reader: Any, packet: Packet) -> int:
    if isinstance(packet, Ether):
        return 1
    if isinstance(packet, (IP, IPv6)):
        return 101
    if packet.__class__.__name__ == "CookedLinux":
        return 113
    link_type = getattr(reader, "linktype", None)
    try:
        return int(link_type) if link_type is not None else 1
    except (TypeError, ValueError):
        return 1


def read_capture(
    path: str | Path,
    *,
    progress: ProgressCallback | None = None,
    is_cancelled: CancelCallback | None = None,
    max_packets: int | None = None,
) -> CaptureSession:
    """Parse a PCAP/PCAPNG file on the calling thread.

    The UI must call this from a worker thread. One malformed packet never
    aborts the whole import; repeated read failures stop parsing with a warning.
    """
    source = validate_capture_file(path)
    file_size = source.stat().st_size
    parser = PacketParser()
    records: list[PacketRecord] = []
    warnings: list[str] = []
    malformed = 0
    truncated = False
    link_types: set[int] = set()
    started = time.monotonic()

    def report(percent: int, message: str) -> None:
        if progress is not None:
            try:
                progress(max(0, min(100, percent)), message)
            except Exception:
                pass

    def warn(message: str) -> None:
        if len(warnings) < MAX_WARNINGS:
            warnings.append(message)

    report(0, "Opening capture\u2026")
    reader = None
    try:
        reader = PcapReader(str(source))
    except Exception as exc:
        raise CaptureError(
            "The capture header was recognized, but the file could not be opened. "
            "It may be truncated or corrupt."
        ) from exc

    try:
        iterator = iter(reader)
        consecutive_failures = 0
        while True:
            if is_cancelled is not None and is_cancelled():
                raise CaptureCancelled()
            if max_packets is not None and len(records) >= max_packets:
                truncated = True
                warn(
                    f"Packet limit of {max_packets:,} reached. "
                    "Remaining packets were not parsed."
                )
                break
            try:
                packet = next(iterator)
            except StopIteration:
                break
            except Exception:
                malformed += 1
                consecutive_failures += 1
                if consecutive_failures >= 3:
                    warn("Parsing stopped after repeated read errors near the end of the file.")
                    break
                continue
            consecutive_failures = 0
            try:
                record = parser.parse_packet(
                    packet,
                    number=len(records) + 1,
                    link_type=_infer_reader_link_type(reader, packet),
                )
            except Exception:
                malformed += 1
                warn("At least one packet could not be decoded and was skipped.")
                continue
            records.append(record)
            link_types.add(record.link_type)

            if len(records) % 50 == 0:
                percent = 0
                try:
                    file_object = getattr(reader, "f", None)
                    if file_object is not None:
                        position = file_object.tell()
                        percent = int(min(99.0, position * 100.0 / max(1, file_size)))
                except Exception:
                    percent = 0
                report(percent, f"{len(records):,} packets parsed\u2026")
    except CaptureCancelled:
        raise
    except CaptureError:
        raise
    except Exception as exc:
        if not records:
            raise CaptureError(
                "The capture could not be parsed. The file may be corrupt or unsupported."
            ) from exc
        warn("Parsing ended early because the capture could not be read further.")
    finally:
        try:
            reader.close()
        except Exception:
            pass

    elapsed = time.monotonic() - started
    if _file_is_truncated(source, file_size):
        warn(
            "The capture ends with an incomplete packet or block. "
            "The final record may be partial."
        )
    if malformed:
        warn(f"{malformed:,} malformed packet(s) were skipped.")
    report(100, f"Parsed {len(records):,} packets")
    return CaptureSession(
        path=source,
        file_size=file_size,
        records=records,
        link_types=tuple(sorted(link_types)),
        warnings=tuple(warnings),
        malformed_packets=malformed,
        truncated=truncated,
        parse_seconds=elapsed,
    )

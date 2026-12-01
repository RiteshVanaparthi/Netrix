"""Protocol metadata helpers that do not depend on Qt or the UI.

Scapy dissection stays in :mod:`netrix.core.packet_parser`; this module turns
raw protocol facts (ports, payload signatures, DNS answers) into concise,
human-readable labels.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

HTTP_METHODS = (
    "GET",
    "POST",
    "HEAD",
    "PUT",
    "DELETE",
    "OPTIONS",
    "PATCH",
    "TRACE",
    "CONNECT",
)

_REQUEST_LINE = re.compile(r"^([A-Z]{3,7}) (\S+) HTTP/(1\.[01]|2(?:\.0)?)$")
_RESPONSE_LINE = re.compile(r"^HTTP/(1\.[01]|2(?:\.0)?) (\d{3})(?: (.*))?$")

HTTPS_PORTS = frozenset({80, 8080, 8000, 8888, 3128})
HTTP_HEADER_LIMIT = 16_384
MAX_HTTP_HEADERS = 60
MAX_HEADER_VALUE_CHARS = 240

DNS_TYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    13: "HINFO",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    35: "NAPTR",
    39: "DNAME",
    41: "OPT",
    43: "DS",
    44: "SSHFP",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    252: "AXFR",
    255: "ANY",
}

DNS_RCODE_NAMES: dict[int, str] = {
    0: "No error",
    1: "Format error",
    2: "Server failure",
    3: "Name does not exist",
    4: "Not implemented",
    5: "Refused",
}

TCP_FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (0x100, "NS"),
    (0x080, "CWR"),
    (0x040, "ECE"),
    (0x020, "URG"),
    (0x010, "ACK"),
    (0x008, "PSH"),
    (0x004, "RST"),
    (0x002, "SYN"),
    (0x001, "FIN"),
)

ICMP_TYPE_NAMES: dict[int, str] = {
    0: "Echo (ping) reply",
    3: "Destination unreachable",
    4: "Source quench",
    5: "Redirect",
    8: "Echo (ping) request",
    9: "Router advertisement",
    10: "Router solicitation",
    11: "Time-to-live exceeded",
    12: "Parameter problem",
    13: "Timestamp request",
    14: "Timestamp reply",
    15: "Information request",
    16: "Information reply",
}

DHCP_MESSAGE_TYPES: dict[int, str] = {
    1: "Discover",
    2: "Offer",
    3: "Request",
    4: "Decline",
    5: "ACK",
    6: "NAK",
    7: "Release",
    8: "Inform",
    9: "Force renew",
    10: "Lease query",
    11: "Lease unassigned",
    12: "Lease unknown",
    13: "Lease active",
}

ICMPV6_TYPE_NAMES: dict[int, str] = {
    1: "Destination unreachable",
    2: "Packet too big",
    3: "Time exceeded",
    4: "Parameter problem",
    128: "Echo request",
    129: "Echo reply",
    130: "Multicast listener query",
    131: "Multicast listener report",
    132: "Multicast listener done",
    133: "Router solicitation",
    134: "Router advertisement",
    135: "Neighbor solicitation",
    136: "Neighbor advertisement",
    137: "Redirect",
    143: "MLDv2 report",
}

ETHER_TYPE_NAMES: dict[int, str] = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8100: "VLAN-tagged",
    0x86DD: "IPv6",
    0x8847: "MPLS",
    0x8863: "PPPoE Discovery",
    0x8864: "PPPoE Session",
    0x888E: "EAPOL",
    0x88CC: "LLDP",
    0x88F7: "PTP",
    0x9000: "Loopback",
}


@dataclass(frozen=True, slots=True)
class HttpMetadata:
    """Metadata parsed from a plain-text HTTP/1.x header block."""

    kind: str  # "request" or "response"
    version: str
    method: str | None = None
    target: str | None = None
    status_code: int | None = None
    reason: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    header_length: int = 0
    body_length: int = 0

    def summary(self) -> str:
        if self.kind == "request":
            line = f"{self.method} {self.target} HTTP/{self.version}"
            host = self.header("host")
            return f"{line} (Host: {host})" if host else line
        reason = f" {self.reason}" if self.reason else ""
        line = f"HTTP/{self.version} {self.status_code}{reason}"
        content_type = self.header("content-type")
        return f"{line} ({content_type})" if content_type else line

    def header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers:
            if key.lower() == lowered:
                return value
        return None


def detect_http(payload: bytes) -> HttpMetadata | None:
    """Recognize a text HTTP/1.x request or response header block.

    Only header metadata is parsed; bodies are never decoded or interpreted.
    """
    if not payload:
        return None
    head = payload[:HTTP_HEADER_LIMIT]
    if b"\x00" in head[:32]:
        return None
    try:
        text = head.decode("latin-1")
    except Exception:
        return None

    separator_index = text.find("\r\n\r\n")
    separator_length = 4
    if separator_index < 0:
        separator_index = text.find("\n\n")
        separator_length = 2
    if separator_index < 0:
        header_text = text
        header_length = len(head)
    else:
        header_text = text[:separator_index]
        header_length = len(header_text.encode("latin-1")) + separator_length

    lines = header_text.splitlines()
    if not lines:
        return None

    first = lines[0].strip()
    kind: str
    method = target = reason = None
    status_code = None
    version = ""

    request_match = _REQUEST_LINE.match(first)
    response_match = _RESPONSE_LINE.match(first)
    if request_match and request_match.group(1) in HTTP_METHODS:
        kind = "request"
        method, target, version = request_match.groups()
    elif response_match:
        kind = "response"
        version, code_text, reason = response_match.groups()
        status_code = int(code_text)
        reason = (reason or "").strip() or None
    else:
        return None

    headers: list[tuple[str, str]] = []
    for line in lines[1 : MAX_HTTP_HEADERS + 1]:
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        headers.append((key[:80], value[:MAX_HEADER_VALUE_CHARS]))

    body_length = max(0, len(payload) - header_length)
    return HttpMetadata(
        kind=kind,
        version=version,
        method=method,
        target=target,
        status_code=status_code,
        reason=reason,
        headers=tuple(headers),
        header_length=header_length,
        body_length=body_length,
    )


def dhcp_message_type_name(value: int | None) -> str:
    if value is None:
        return "DHCP"
    return DHCP_MESSAGE_TYPES.get(int(value), f"DHCP option 53/{int(value)}")


def dns_type_name(value: int | None) -> str:
    if value is None:
        return "?"
    return DNS_TYPE_NAMES.get(int(value), f"TYPE{int(value)}")


def dns_rcode_name(value: int | None) -> str:
    if value is None:
        return "?"
    return DNS_RCODE_NAMES.get(int(value), f"RCODE{int(value)}")


def tcp_flags_names(flag_bits: int | None) -> str:
    if not flag_bits:
        return "None"
    names = [name for bit, name in TCP_FLAG_NAMES if flag_bits & bit]
    return ", ".join(names) if names else "None"


def icmp_type_name(icmp_type: int | None, *, ipv6: bool = False) -> str:
    if icmp_type is None:
        return "ICMP"
    table = ICMPV6_TYPE_NAMES if ipv6 else ICMP_TYPE_NAMES
    return table.get(int(icmp_type), f"Type {int(icmp_type)}")


def ether_type_name(value: int | None) -> str:
    if value is None:
        return "Unknown EtherType"
    return ETHER_TYPE_NAMES.get(int(value), f"EtherType 0x{int(value):04x}")


def classify_protocol(
    *,
    network_protocol: str,
    transport: str | None,
    source_port: int | None,
    destination_port: int | None,
    has_dns: bool,
    has_http: bool,
    has_dhcp: bool = False,
) -> str:
    """Choose the highest useful protocol label for the packet list."""
    if network_protocol == "ARP":
        return "ARP"
    if transport == "TCP":
        if has_dns:
            return "DNS"
        if has_http:
            return "HTTP"
        return "TCP"
    if transport == "UDP":
        if has_dhcp or 67 in (source_port, destination_port) or 68 in (
            source_port,
            destination_port,
        ):
            return "DHCP"
        if has_dns or 53 in (source_port, destination_port):
            return "DNS"
        return "UDP"
    if transport in {"ICMP", "ICMPv6", "IGMP"}:
        return transport
    if network_protocol in {"IPv4", "IPv6"}:
        return network_protocol
    return network_protocol or "Other"

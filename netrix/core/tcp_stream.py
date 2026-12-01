"""Follow TCP Stream: reconstruct TCP conversations and payload streams."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from scapy.layers.inet import TCP
from scapy.packet import Raw

from netrix.core.conversations import Conversation
from netrix.core.formatting import format_endpoint
from netrix.core.hexdump import render_hexdump
from netrix.core.packet_parser import dissect_raw
from netrix.core.packet_record import PacketRecord
from netrix.core.protocol_classifier import tcp_flags_names


def _extract_tcp_payload(record: PacketRecord) -> bytes:
    """Return the TCP application payload bytes for ``record``."""
    if not record.raw_bytes:
        return b""
    packet = dissect_raw(record.raw_bytes, record.link_type)
    if packet is None or not packet.haslayer(TCP):
        return b""
    tcp_layer = packet.getlayer(TCP)
    if tcp_layer is None:
        return b""
    payload = tcp_layer.payload
    if payload is None:
        return b""
    if isinstance(payload, Raw):
        return bytes(payload.load)
    raw_payload = bytes(payload)
    return raw_payload


def _decode_ascii_safe(data: bytes) -> str:
    """Render bytes as printable ASCII/UTF-8 with dots for control bytes."""
    if not data:
        return ""
    chars: list[str] = []
    for byte in data:
        if byte in (9, 10, 13) or 32 <= byte <= 126:
            chars.append(chr(byte))
        else:
            chars.append(".")
    return "".join(chars)


@dataclass(frozen=True, slots=True)
class StreamSegment:
    """A single TCP packet's contribution to a reconstructed stream."""

    packet_number: int
    timestamp: float | None
    direction: str  # "C->S" or "S->C"
    source: str
    destination: str
    seq: int | None
    ack: int | None
    flags: str
    payload: bytes
    is_retransmission: bool = False
    is_out_of_order: bool = False

    @property
    def payload_length(self) -> int:
        return len(self.payload)

    @property
    def ascii_text(self) -> str:
        return _decode_ascii_safe(self.payload)


@dataclass(frozen=True, slots=True)
class TcpStream:
    """Reconstructed bidirectional TCP stream."""

    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    segments: tuple[StreamSegment, ...]
    packet_numbers: tuple[int, ...]
    client_bytes: int
    server_bytes: int
    retransmission_count: int
    out_of_order_count: int

    @property
    def client_endpoint(self) -> str:
        return format_endpoint(self.client_ip, self.client_port)

    @property
    def server_endpoint(self) -> str:
        return format_endpoint(self.server_ip, self.server_port)

    @property
    def total_packets(self) -> int:
        return len(self.segments)

    @property
    def total_bytes(self) -> int:
        return self.client_bytes + self.server_bytes

    def client_payload(self, *, include_retransmissions: bool = False) -> bytes:
        chunks = [
            seg.payload
            for seg in self.segments
            if seg.direction == "C->S"
            and seg.payload
            and (include_retransmissions or not seg.is_retransmission)
        ]
        return b"".join(chunks)

    def server_payload(self, *, include_retransmissions: bool = False) -> bytes:
        chunks = [
            seg.payload
            for seg in self.segments
            if seg.direction == "S->C"
            and seg.payload
            and (include_retransmissions or not seg.is_retransmission)
        ]
        return b"".join(chunks)

    def render_text(
        self,
        *,
        mode: str = "ascii",
        direction_filter: str = "both",
        include_retransmissions: bool = False,
    ) -> str:
        """Render the stream in ``ascii``, ``utf-8``, or ``hex`` mode."""
        lines: list[str] = []
        for seg in self.segments:
            if direction_filter == "client" and seg.direction != "C->S":
                continue
            if direction_filter == "server" and seg.direction != "S->C":
                continue
            if not seg.payload:
                continue
            if seg.is_retransmission and not include_retransmissions:
                continue
            tag = f"[{seg.direction} #{seg.packet_number} | {len(seg.payload)} B]"
            if seg.is_retransmission:
                tag += " [RETRANSMISSION]"
            elif seg.is_out_of_order:
                tag += " [OUT-OF-ORDER]"
            if mode == "hex":
                lines.append(tag)
                lines.append(render_hexdump(seg.payload))
            elif mode == "utf-8":
                lines.append(tag)
                lines.append(seg.payload.decode("utf-8", errors="replace"))
            else:
                lines.append(tag)
                lines.append(seg.ascii_text)
        if not lines:
            return "(No TCP application payload bytes in this direction.)"
        return "\n".join(lines)


@dataclass(frozen=True, slots=True)
class TcpStreamSummary:
    """Lightweight summary for listing all TCP streams in a capture."""

    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    packet_count: int
    payload_bytes: int
    has_syn: bool
    has_rst: bool
    has_fin: bool

    @property
    def label(self) -> str:
        return (
            f"{format_endpoint(self.client_ip, self.client_port)} "
            f"\u2194 {format_endpoint(self.server_ip, self.server_port)}"
        )


def _stream_tuple_for_record(
    record: PacketRecord,
) -> tuple[tuple[str, int], tuple[str, int]] | None:
    if record.transport != "TCP":
        return None
    if not record.source_ip or not record.destination_ip:
        return None
    if record.source_port is None or record.destination_port is None:
        return None
    src = (record.source_ip, record.source_port)
    dst = (record.destination_ip, record.destination_port)
    return (src, dst) if src <= dst else (dst, src)


def follow_tcp_stream(
    records: Sequence[PacketRecord],
    *,
    seed_record: PacketRecord | None = None,
    conversation: Conversation | None = None,
    endpoints: tuple[tuple[str, int], tuple[str, int]] | None = None,
) -> TcpStream | None:
    """Reconstruct a TCP stream matching ``seed_record``, ``conversation``, or ``endpoints``."""
    target_key: tuple[tuple[str, int], tuple[str, int]] | None = None
    if seed_record is not None:
        target_key = _stream_tuple_for_record(seed_record)
    elif conversation is not None and conversation.protocol == "TCP":
        if (
            conversation.endpoint_a.address
            and conversation.endpoint_a.port is not None
            and conversation.endpoint_b.address
            and conversation.endpoint_b.port is not None
        ):
            a = (conversation.endpoint_a.address, conversation.endpoint_a.port)
            b = (conversation.endpoint_b.address, conversation.endpoint_b.port)
            target_key = (a, b) if a <= b else (b, a)
    elif endpoints is not None:
        a, b = endpoints
        target_key = (a, b) if a <= b else (b, a)

    if target_key is None:
        return None

    matched = [
        record for record in records if _stream_tuple_for_record(record) == target_key
    ]
    if not matched:
        return None

    matched.sort(
        key=lambda r: (
            r.timestamp if r.timestamp is not None else float(r.number),
            r.number,
        )
    )

    # Identify client: the sender of the first pure SYN, otherwise the first packet's source.
    client_ep = (matched[0].source_ip or "", matched[0].source_port or 0)
    server_ep = (matched[0].destination_ip or "", matched[0].destination_port or 0)
    for rec in matched:
        if rec.tcp_syn and not rec.tcp_ack_flag:
            client_ep = (rec.source_ip or "", rec.source_port or 0)
            server_ep = (rec.destination_ip or "", rec.destination_port or 0)
            break

    next_seq: dict[str, int | None] = {"C->S": None, "S->C": None}
    segments: list[StreamSegment] = []
    packet_numbers: list[int] = []
    client_bytes = 0
    server_bytes = 0
    retrans_count = 0
    ooo_count = 0

    for rec in matched:
        src_ep = (rec.source_ip or "", rec.source_port or 0)
        direction = "C->S" if src_ep == client_ep else "S->C"
        payload = _extract_tcp_payload(rec)
        payload_len = len(payload) if payload else rec.tcp_payload_length

        is_retrans = False
        is_ooo = False
        expected = next_seq[direction]
        seq = rec.tcp_seq
        if seq is not None:
            if expected is not None:
                if seq < expected and payload_len > 0:
                    is_retrans = True
                    retrans_count += 1
                elif seq > expected:
                    is_ooo = True
                    ooo_count += 1
            advance = payload_len + (1 if (rec.tcp_syn or rec.tcp_fin) else 0)
            candidate_next = (seq + advance) & 0xFFFFFFFF
            if expected is None or (not is_retrans and candidate_next > expected):
                next_seq[direction] = candidate_next

        flags = tcp_flags_names(rec.tcp_flags or 0) if rec.tcp_flags is not None else ""
        if direction == "C->S" and not is_retrans:
            client_bytes += payload_len
        elif direction == "S->C" and not is_retrans:
            server_bytes += payload_len

        packet_numbers.append(rec.number)
        segments.append(
            StreamSegment(
                packet_number=rec.number,
                timestamp=rec.timestamp,
                direction=direction,
                source=format_endpoint(rec.source_ip, rec.source_port),
                destination=format_endpoint(rec.destination_ip, rec.destination_port),
                seq=rec.tcp_seq,
                ack=rec.tcp_ack,
                flags=flags,
                payload=payload,
                is_retransmission=is_retrans,
                is_out_of_order=is_ooo,
            )
        )

    return TcpStream(
        client_ip=client_ep[0],
        client_port=client_ep[1],
        server_ip=server_ep[0],
        server_port=server_ep[1],
        segments=tuple(segments),
        packet_numbers=tuple(packet_numbers),
        client_bytes=client_bytes,
        server_bytes=server_bytes,
        retransmission_count=retrans_count,
        out_of_order_count=ooo_count,
    )


def list_tcp_streams(records: Sequence[PacketRecord]) -> list[TcpStreamSummary]:
    """Return summaries of all TCP streams present in ``records``."""
    grouped: dict[tuple[tuple[str, int], tuple[str, int]], list[PacketRecord]] = {}
    for rec in records:
        key = _stream_tuple_for_record(rec)
        if key is not None:
            grouped.setdefault(key, []).append(rec)

    summaries: list[TcpStreamSummary] = []
    for key, recs in grouped.items():
        recs.sort(key=lambda r: r.number)
        client = (recs[0].source_ip or "", recs[0].source_port or 0)
        server = (recs[0].destination_ip or "", recs[0].destination_port or 0)
        for rec in recs:
            if rec.tcp_syn and not rec.tcp_ack_flag:
                client = (rec.source_ip or "", rec.source_port or 0)
                server = (rec.destination_ip or "", rec.destination_port or 0)
                break
        payload_bytes = sum(r.tcp_payload_length for r in recs)
        summaries.append(
            TcpStreamSummary(
                client_ip=client[0],
                client_port=client[1],
                server_ip=server[0],
                server_port=server[1],
                packet_count=len(recs),
                payload_bytes=payload_bytes,
                has_syn=any(r.tcp_syn for r in recs),
                has_rst=any(r.tcp_rst for r in recs),
                has_fin=any(r.tcp_fin for r in recs),
            )
        )
    summaries.sort(key=lambda s: (-s.packet_count, -s.payload_bytes, s.label))
    return summaries

"""TCP performance analyzer: retransmissions, dup ACKs, OOO, resets, handshakes."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from netrix.core.formatting import format_endpoint
from netrix.core.packet_record import PacketRecord

UNUSUAL_HANDSHAKE_MS = 200.0


@dataclass(frozen=True, slots=True)
class TcpIssue:
    packet_number: int
    timestamp: float | None
    issue_type: str  # "Retransmission", "Duplicate ACK", "Out-of-Order", "Reset", "Slow Handshake"
    stream_label: str
    detail: str


@dataclass(frozen=True, slots=True)
class TcpHandshakeStat:
    stream_label: str
    syn_packet: int
    ack_packet: int | None
    handshake_ms: float | None
    is_unusual: bool


@dataclass(slots=True)
class TcpDiagnosticsReport:
    total_tcp_packets: int = 0
    stream_count: int = 0
    retransmissions: int = 0
    duplicate_acks: int = 0
    out_of_order: int = 0
    resets: int = 0
    unusual_handshakes: int = 0
    handshakes: list[TcpHandshakeStat] = field(default_factory=list)
    issues: list[TcpIssue] = field(default_factory=list)


def _stream_key(
    rec: PacketRecord,
) -> tuple[tuple[str, int], tuple[str, int]] | None:
    if rec.transport != "TCP":
        return None
    if not rec.source_ip or not rec.destination_ip:
        return None
    if rec.source_port is None or rec.destination_port is None:
        return None
    a = (rec.source_ip, rec.source_port)
    b = (rec.destination_ip, rec.destination_port)
    return (a, b) if a <= b else (b, a)


def analyze_tcp_performance(
    records: Sequence[PacketRecord],
    *,
    slow_handshake_ms: float = UNUSUAL_HANDSHAKE_MS,
) -> TcpDiagnosticsReport:
    """Analyze TCP packets for retransmissions, dup ACKs, OOO, resets, and slow handshakes."""
    streams: dict[tuple[tuple[str, int], tuple[str, int]], list[PacketRecord]] = {}
    total_tcp = 0
    for rec in records:
        key = _stream_key(rec)
        if key is not None:
            total_tcp += 1
            streams.setdefault(key, []).append(rec)

    report = TcpDiagnosticsReport(
        total_tcp_packets=total_tcp,
        stream_count=len(streams),
    )

    for key, recs in streams.items():
        recs.sort(
            key=lambda r: (
                r.timestamp if r.timestamp is not None else float(r.number),
                r.number,
            )
        )
        ep_a = format_endpoint(key[0][0], key[0][1])
        ep_b = format_endpoint(key[1][0], key[1][1])
        stream_label = f"{ep_a} \u2194 {ep_b}"

        next_seq: dict[tuple[str, int], int | None] = {key[0]: None, key[1]: None}
        last_ack: dict[tuple[str, int], tuple[int | None, int]] = {}
        syn_time: float | None = None
        syn_packet: int | None = None
        handshake_done = False

        for rec in recs:
            src = (rec.source_ip or "", rec.source_port or 0)
            payload_len = rec.tcp_payload_length

            # Reset
            if rec.tcp_rst:
                report.resets += 1
                report.issues.append(
                    TcpIssue(
                        packet_number=rec.number,
                        timestamp=rec.timestamp,
                        issue_type="Reset",
                        stream_label=stream_label,
                        detail=f"TCP RST from {format_endpoint(rec.source_ip, rec.source_port)}",
                    )
                )

            # Handshake timing
            if rec.tcp_syn and not rec.tcp_ack_flag and syn_packet is None:
                syn_packet = rec.number
                syn_time = rec.timestamp
            elif (
                syn_packet is not None
                and not handshake_done
                and rec.tcp_ack_flag
                and not rec.tcp_syn
                and payload_len == 0
            ):
                handshake_done = True
                hs_ms: float | None = None
                is_unusual = False
                if syn_time is not None and rec.timestamp is not None:
                    delta = (rec.timestamp - syn_time) * 1000.0
                    if delta >= 0:
                        hs_ms = round(delta, 3)
                        is_unusual = hs_ms > slow_handshake_ms
                report.handshakes.append(
                    TcpHandshakeStat(
                        stream_label=stream_label,
                        syn_packet=syn_packet,
                        ack_packet=rec.number,
                        handshake_ms=hs_ms,
                        is_unusual=is_unusual,
                    )
                )
                if is_unusual and hs_ms is not None:
                    report.unusual_handshakes += 1
                    report.issues.append(
                        TcpIssue(
                            packet_number=rec.number,
                            timestamp=rec.timestamp,
                            issue_type="Slow Handshake",
                            stream_label=stream_label,
                            detail=f"3-way handshake took {hs_ms:.1f} ms (> {slow_handshake_ms:.0f} ms)",
                        )
                    )

            # Sequence tracking (retransmission & out-of-order)
            seq = rec.tcp_seq
            if seq is not None:
                expected = next_seq.get(src)
                is_retrans = False
                if expected is not None:
                    if seq < expected and (payload_len > 0 or rec.tcp_syn or rec.tcp_fin):
                        is_retrans = True
                        report.retransmissions += 1
                        report.issues.append(
                            TcpIssue(
                                packet_number=rec.number,
                                timestamp=rec.timestamp,
                                issue_type="Retransmission",
                                stream_label=stream_label,
                                detail=f"seq={seq} < expected={expected} ({payload_len} B)",
                            )
                        )
                    elif seq > expected:
                        report.out_of_order += 1
                        report.issues.append(
                            TcpIssue(
                                packet_number=rec.number,
                                timestamp=rec.timestamp,
                                issue_type="Out-of-Order",
                                stream_label=stream_label,
                                detail=f"seq={seq} > expected={expected}",
                            )
                        )
                advance = payload_len + (1 if (rec.tcp_syn or rec.tcp_fin) else 0)
                candidate_next = (seq + advance) & 0xFFFFFFFF
                if expected is None or (not is_retrans and candidate_next > expected):
                    next_seq[src] = candidate_next

            # Duplicate ACK detection (same ACK, zero payload, not SYN/FIN/RST)
            if (
                rec.tcp_ack_flag
                and not rec.tcp_syn
                and not rec.tcp_fin
                and not rec.tcp_rst
                and payload_len == 0
                and rec.tcp_ack is not None
            ):
                prev_ack, count = last_ack.get(src, (None, 0))
                if prev_ack == rec.tcp_ack:
                    count += 1
                    last_ack[src] = (prev_ack, count)
                    if count >= 2:
                        report.duplicate_acks += 1
                        report.issues.append(
                            TcpIssue(
                                packet_number=rec.number,
                                timestamp=rec.timestamp,
                                issue_type="Duplicate ACK",
                                stream_label=stream_label,
                                detail=f"ack={rec.tcp_ack} (repeat #{count})",
                            )
                        )
                else:
                    last_ack[src] = (rec.tcp_ack, 1)

    report.issues.sort(key=lambda i: i.packet_number)
    return report

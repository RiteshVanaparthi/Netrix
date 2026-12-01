"""Chronological packet timeline and notable event extraction."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from netrix.core.formatting import format_timestamp_utc
from netrix.core.packet_record import PacketRecord


@dataclass(frozen=True, slots=True)
class TimelineBucket:
    index: int
    start_time: float | None
    end_time: float | None
    first_packet_number: int
    last_packet_number: int
    packet_count: int
    total_bytes: int
    dominant_protocol: str


@dataclass(frozen=True, slots=True)
class TimelineEvent:
    packet_number: int
    timestamp: float | None
    category: str  # "TCP Reset", "DNS Error", "ICMP", "Bookmark", "Spike", "Handshake"
    summary: str

    @property
    def time_label(self) -> str:
        return format_timestamp_utc(self.timestamp)


@dataclass(slots=True)
class PacketTimeline:
    buckets: list[TimelineBucket] = field(default_factory=list)
    events: list[TimelineEvent] = field(default_factory=list)
    first_timestamp: float | None = None
    last_timestamp: float | None = None


def build_packet_timeline(
    records: Sequence[PacketRecord],
    *,
    bookmarked_numbers: frozenset[int] | set[int] | None = None,
    bucket_count: int = 32,
) -> PacketTimeline:
    """Build chronological buckets and jump-to-event markers for ``records``."""
    if not records:
        return PacketTimeline()

    ordered = sorted(
        records,
        key=lambda r: (r.timestamp if r.timestamp is not None else float(r.number), r.number),
    )
    bookmarked = bookmarked_numbers or frozenset()
    timestamps = [r.timestamp for r in ordered if r.timestamp is not None]
    first_ts = min(timestamps) if timestamps else None
    last_ts = max(timestamps) if timestamps else None

    buckets: list[TimelineBucket] = []
    n = len(ordered)
    effective_buckets = max(1, min(bucket_count, n))
    chunk_size = max(1, (n + effective_buckets - 1) // effective_buckets)

    for idx, start_idx in enumerate(range(0, n, chunk_size)):
        chunk = ordered[start_idx : start_idx + chunk_size]
        proto_counts: dict[str, int] = {}
        total_bytes = 0
        chunk_ts: list[float] = []
        for rec in chunk:
            proto_counts[rec.protocol] = proto_counts.get(rec.protocol, 0) + 1
            total_bytes += rec.length
            if rec.timestamp is not None:
                chunk_ts.append(rec.timestamp)
        dominant = max(proto_counts.items(), key=lambda kv: kv[1])[0]
        buckets.append(
            TimelineBucket(
                index=idx,
                start_time=min(chunk_ts) if chunk_ts else None,
                end_time=max(chunk_ts) if chunk_ts else None,
                first_packet_number=chunk[0].number,
                last_packet_number=chunk[-1].number,
                packet_count=len(chunk),
                total_bytes=total_bytes,
                dominant_protocol=dominant,
            )
        )

    events: list[TimelineEvent] = []
    for rec in ordered:
        if rec.number in bookmarked:
            events.append(
                TimelineEvent(
                    packet_number=rec.number,
                    timestamp=rec.timestamp,
                    category="Bookmark",
                    summary=f"#{rec.number} {rec.protocol}: {rec.info}",
                )
            )
        if rec.tcp_rst:
            events.append(
                TimelineEvent(
                    packet_number=rec.number,
                    timestamp=rec.timestamp,
                    category="TCP Reset",
                    summary=f"#{rec.number} RST {rec.display_source} \u2192 {rec.display_destination}",
                )
            )
        elif rec.protocol == "DNS" and rec.dns_is_response and rec.dns_rcode not in (None, 0):
            events.append(
                TimelineEvent(
                    packet_number=rec.number,
                    timestamp=rec.timestamp,
                    category="DNS Error",
                    summary=f"#{rec.number} DNS rcode={rec.dns_rcode} ({rec.dns_query or 'query'})",
                )
            )
        elif rec.protocol in ("ICMP", "ICMPv6"):
            events.append(
                TimelineEvent(
                    packet_number=rec.number,
                    timestamp=rec.timestamp,
                    category="ICMP",
                    summary=f"#{rec.number} {rec.protocol}: {rec.info}",
                )
            )

    return PacketTimeline(
        buckets=buckets,
        events=events[:300],
        first_timestamp=first_ts,
        last_timestamp=last_ts,
    )

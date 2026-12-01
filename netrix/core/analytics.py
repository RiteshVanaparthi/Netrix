"""Capture-derived analytics: protocol mix, hosts, packet sizes, timeline."""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field

from netrix.core.packet_record import PacketRecord

SIZE_BINS: tuple[tuple[str, int, int | None], ...] = (
    ("0\u201363", 0, 63),
    ("64\u2013127", 64, 127),
    ("128\u2013255", 128, 255),
    ("256\u2013511", 256, 511),
    ("512\u20131023", 512, 1023),
    ("1024\u20131513", 1024, 1513),
    ("1514+", 1514, None),
)

_WIDE_TIME_STEPS: tuple[float, ...] = (
    0.001,
    0.002,
    0.005,
    0.01,
    0.02,
    0.05,
    0.1,
    0.2,
    0.5,
    1.0,
    2.0,
    5.0,
    10.0,
    15.0,
    30.0,
    60.0,
    120.0,
    300.0,
    600.0,
    900.0,
    1800.0,
    3600.0,
    7200.0,
    21600.0,
    43200.0,
    86400.0,
    172800.0,
    604800.0,
)
TARGET_TIME_BUCKETS = 60
MAX_TIME_BUCKETS = 120


@dataclass(frozen=True, slots=True)
class ProtocolStat:
    protocol: str
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class HostStat:
    host: str
    packets_sent: int
    bytes_sent: int
    packets_received: int
    bytes_received: int

    @property
    def total_packets(self) -> int:
        return self.packets_sent + self.packets_received

    @property
    def total_bytes(self) -> int:
        return self.bytes_sent + self.bytes_received


@dataclass(frozen=True, slots=True)
class SizeBinStat:
    label: str
    start: int
    end: int | None
    packets: int
    bytes: int


@dataclass(frozen=True, slots=True)
class TimeBucket:
    start: float
    end: float
    packets: int
    bytes: int


@dataclass(slots=True)
class Analytics:
    packet_count: int = 0
    total_bytes: int = 0
    average_size: float = 0.0
    protocol_stats: list[ProtocolStat] = field(default_factory=list)
    top_talkers: list[HostStat] = field(default_factory=list)
    host_count: int = 0
    size_bins: list[SizeBinStat] = field(default_factory=list)
    time_buckets: list[TimeBucket] = field(default_factory=list)
    bucket_seconds: float | None = None
    first_timestamp: float | None = None
    last_timestamp: float | None = None

    @property
    def duration(self) -> float | None:
        if self.first_timestamp is None or self.last_timestamp is None:
            return None
        return max(0.0, self.last_timestamp - self.first_timestamp)


def _host_label(record: PacketRecord, *, source: bool) -> str | None:
    if source:
        return record.source_ip or record.source_mac
    return record.destination_ip or record.destination_mac


def _choose_bucket_width(span: float) -> float:
    if span <= 0:
        return 1.0
    raw = span / TARGET_TIME_BUCKETS
    for step in _WIDE_TIME_STEPS:
        if step >= raw:
            return step
    return math.ceil(raw / 86400.0) * 86400.0


def _build_time_buckets(
    records: Sequence[PacketRecord],
    *,
    target_buckets: int = TARGET_TIME_BUCKETS,
) -> tuple[list[TimeBucket], float | None]:
    timestamped = [record for record in records if record.timestamp is not None]
    if not timestamped:
        return [], None
    first = min(record.timestamp for record in timestamped)  # type: ignore[type-var]
    last = max(record.timestamp for record in timestamped)  # type: ignore[type-var]
    span = max(0.0, last - first)
    width = _choose_bucket_width(span)
    if width <= 0:
        width = 1.0
    start = math.floor(first / width) * width
    bucket_count = int(math.floor((last - start) / width)) + 1
    if bucket_count > MAX_TIME_BUCKETS:
        # Very long spans can still exceed the target due to alignment; widen.
        width = math.ceil(span / MAX_TIME_BUCKETS / width) * width
        start = math.floor(first / width) * width
        bucket_count = int(math.floor((last - start) / width)) + 1
    bucket_count = max(1, min(bucket_count, MAX_TIME_BUCKETS + 1))

    buckets = [
        TimeBucket(start=start + index * width, end=start + (index + 1) * width, packets=0, bytes=0)
        for index in range(bucket_count)
    ]
    for record in timestamped:
        index = int((record.timestamp - start) // width)  # type: ignore[operator]
        index = max(0, min(index, len(buckets) - 1))
        bucket = buckets[index]
        # Frozen dataclass is replaced via __dict__-free construction below.
        buckets[index] = TimeBucket(
            start=bucket.start,
            end=bucket.end,
            packets=bucket.packets + 1,
            bytes=bucket.bytes + record.length,
        )
    return buckets, width


def compute_analytics(records: Sequence[PacketRecord], *, top_n: int = 10) -> Analytics:
    analytics = Analytics(packet_count=len(records))
    if not records:
        analytics.size_bins = [
            SizeBinStat(label, start, end, 0, 0) for label, start, end in SIZE_BINS
        ]
        return analytics

    analytics.total_bytes = sum(record.length for record in records)
    analytics.average_size = analytics.total_bytes / len(records)

    protocol_counts: dict[str, list[int]] = {}
    host_totals: dict[str, list[int]] = {}
    size_counts: dict[str, list[int]] = {label: [0, 0] for label, _, _ in SIZE_BINS}
    timestamps: list[float] = []

    for record in records:
        stats = protocol_counts.setdefault(record.protocol, [0, 0])
        stats[0] += 1
        stats[1] += record.length

        source = _host_label(record, source=True)
        destination = _host_label(record, source=False)
        if source:
            source_stats = host_totals.setdefault(source, [0, 0, 0, 0])
            source_stats[0] += 1
            source_stats[1] += record.length
        if destination:
            destination_stats = host_totals.setdefault(destination, [0, 0, 0, 0])
            destination_stats[2] += 1
            destination_stats[3] += record.length

        for label, start, end in SIZE_BINS:
            if record.length >= start and (end is None or record.length <= end):
                size_counts[label][0] += 1
                size_counts[label][1] += record.length
                break

        if record.timestamp is not None:
            timestamps.append(record.timestamp)

    analytics.protocol_stats = [
        ProtocolStat(protocol, packets, byte_count)
        for protocol, (packets, byte_count) in sorted(
            protocol_counts.items(), key=lambda item: (-item[1][0], item[0].casefold())
        )
    ]
    analytics.host_count = len(host_totals)
    hosts = [
        HostStat(host, sent[0], sent[1], sent[2], sent[3])
        for host, sent in host_totals.items()
    ]
    hosts.sort(key=lambda stat: (-stat.total_bytes, -stat.total_packets, stat.host.casefold()))
    analytics.top_talkers = hosts[:top_n]
    analytics.size_bins = [
        SizeBinStat(label, start, end, size_counts[label][0], size_counts[label][1])
        for label, start, end in SIZE_BINS
    ]
    analytics.time_buckets, analytics.bucket_seconds = _build_time_buckets(records)
    if timestamps:
        analytics.first_timestamp = min(timestamps)
        analytics.last_timestamp = max(timestamps)
    return analytics

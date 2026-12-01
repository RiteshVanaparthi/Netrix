"""Analytics derived exclusively from packet records."""

from __future__ import annotations

from netrix.core.analytics import SIZE_BINS, compute_analytics
from tests.helpers import make_record


def _record(number, src, dst, length, timestamp, protocol="TCP", transport="TCP"):
    return make_record(
        number,
        source_ip=src,
        destination_ip=dst,
        source_port=1000 + number,
        destination_port=80,
        protocol=protocol,
        transport=transport,
        length=length,
        timestamp=timestamp,
    )


def test_empty_analytics_has_zeroed_size_bins() -> None:
    analytics = compute_analytics([])
    assert analytics.packet_count == 0
    assert analytics.total_bytes == 0
    assert analytics.average_size == 0.0
    assert analytics.protocol_stats == []
    assert analytics.top_talkers == []
    assert analytics.host_count == 0
    assert analytics.time_buckets == []
    assert analytics.bucket_seconds is None
    assert len(analytics.size_bins) == len(SIZE_BINS)
    assert all(bin.packets == 0 for bin in analytics.size_bins)


def test_protocol_stats_and_totals() -> None:
    records = [
        _record(1, "10.0.0.1", "10.0.0.2", 100, 0.0),
        _record(2, "10.0.0.2", "10.0.0.1", 300, 10.0),
        _record(3, "10.0.0.1", "10.0.0.3", 1000, 20.0, protocol="UDP", transport="UDP"),
    ]
    analytics = compute_analytics(records)
    assert analytics.packet_count == 3
    assert analytics.total_bytes == 1400
    assert analytics.average_size == 1400 / 3
    assert analytics.host_count == 3
    stats = {stat.protocol: stat for stat in analytics.protocol_stats}
    assert stats["TCP"].packets == 2
    assert stats["TCP"].bytes == 400
    assert stats["UDP"].packets == 1
    assert stats["UDP"].bytes == 1000


def test_top_talkers_count_both_directions() -> None:
    records = [
        _record(1, "10.0.0.1", "10.0.0.2", 100, 0.0),
        _record(2, "10.0.0.2", "10.0.0.1", 300, 10.0),
        _record(3, "10.0.0.1", "10.0.0.3", 1000, 20.0),
    ]
    analytics = compute_analytics(records)
    assert analytics.top_talkers[0].host == "10.0.0.1"
    assert analytics.top_talkers[0].total_bytes == 1400
    assert analytics.top_talkers[0].packets_sent == 2
    assert analytics.top_talkers[0].packets_received == 1
    host_b = next(host for host in analytics.top_talkers if host.host == "10.0.0.2")
    assert host_b.bytes_sent == 300
    assert host_b.bytes_received == 100
    assert host_b.total_bytes == 400


def test_packet_size_bins_include_boundaries() -> None:
    lengths = [0, 63, 64, 127, 128, 255, 256, 511, 512, 1023, 1024, 1513, 1514, 2000]
    records = [
        _record(index + 1, "10.0.0.1", "10.0.0.2", length, float(index))
        for index, length in enumerate(lengths)
    ]
    analytics = compute_analytics(records)
    bins = {bin.label: bin.packets for bin in analytics.size_bins}
    assert bins["0\u201363"] == 2
    assert bins["64\u2013127"] == 2
    assert bins["128\u2013255"] == 2
    assert bins["256\u2013511"] == 2
    assert bins["512\u20131023"] == 2
    assert bins["1024\u20131513"] == 2
    assert bins["1514+"] == 2
    assert sum(bin.bytes for bin in analytics.size_bins) == sum(lengths)


def test_time_buckets_cover_all_timestamped_packets() -> None:
    records = [
        _record(1, "10.0.0.1", "10.0.0.2", 100, 0.0),
        _record(2, "10.0.0.1", "10.0.0.2", 100, 10.0),
        _record(3, "10.0.0.1", "10.0.0.2", 100, 20.0),
    ]
    analytics = compute_analytics(records)
    assert analytics.bucket_seconds is not None
    assert sum(bucket.packets for bucket in analytics.time_buckets) == 3
    assert sum(bucket.bytes for bucket in analytics.time_buckets) == 300
    assert analytics.first_timestamp == 0.0
    assert analytics.last_timestamp == 20.0
    assert analytics.duration == 20.0
    starts = [bucket.start for bucket in analytics.time_buckets]
    assert starts == sorted(starts)


def test_records_without_timestamps_still_count_but_have_no_timeline() -> None:
    records = [
        _record(1, "10.0.0.1", "10.0.0.2", 100, None),
        _record(2, "10.0.0.2", "10.0.0.1", 50, None),
    ]
    analytics = compute_analytics(records)
    assert analytics.packet_count == 2
    assert analytics.time_buckets == []
    assert analytics.bucket_seconds is None
    assert analytics.first_timestamp is None
    assert analytics.duration is None


def test_single_packet_timeline() -> None:
    analytics = compute_analytics([_record(1, "10.0.0.1", "10.0.0.2", 42, 123.0)])
    assert len(analytics.time_buckets) == 1
    assert analytics.time_buckets[0].packets == 1
    assert analytics.time_buckets[0].bytes == 42


def test_top_n_limits_talkers() -> None:
    records = [
        _record(index, f"10.0.0.{index}", "10.0.0.250", index, float(index))
        for index in range(1, 15)
    ]
    analytics = compute_analytics(records, top_n=3)
    assert len(analytics.top_talkers) == 3
    assert analytics.host_count == 15


def test_mac_only_records_count_as_hosts() -> None:
    record = make_record(
        1,
        source_ip=None,
        destination_ip=None,
        source_mac="aa:aa:aa:aa:aa:01",
        destination_mac="bb:bb:bb:bb:bb:02",
        length=64,
        timestamp=1.0,
    )
    analytics = compute_analytics([record])
    assert analytics.host_count == 2
    assert {host.host for host in analytics.top_talkers} == {
        "aa:aa:aa:aa:aa:01",
        "bb:bb:bb:bb:bb:02",
    }

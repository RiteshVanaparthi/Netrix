"""Real-world / edge-case PCAP tests and bounded live-capture buffer tests."""

from __future__ import annotations

from pathlib import Path

from netrix.core.analytics import compute_analytics
from netrix.core.dns_correlation import correlate_dns
from netrix.core.live_capture import LiveCaptureBuffer
from netrix.core.packet_parser import read_capture
from netrix.core.protocol_insights import analyze_protocol_insights
from netrix.core.tcp_diagnostics import analyze_tcp_performance

CASES_DIR = Path(__file__).resolve().parents[1] / "samples" / "test_cases"


def test_fragmented_ipv4_capture() -> None:
    session = read_capture(CASES_DIR / "ipv4-fragmented.pcap")
    assert session.packet_count >= 3
    assert all(r.network_protocol == "IPv4" for r in session.records)


def test_ipv6_traffic_capture() -> None:
    session = read_capture(CASES_DIR / "ipv6-traffic.pcap")
    assert session.packet_count == 4
    insights = analyze_protocol_insights(session.records)
    assert insights.ipv6_packets == 4
    assert insights.ipv6_bytes > 0


def test_dns_failures_and_unanswered_capture() -> None:
    session = read_capture(CASES_DIR / "dns-failures.pcap")
    report = correlate_dns(session.records)
    assert report.total_queries == 4
    assert report.matched_count == 3
    assert report.unanswered_count == 1
    assert report.failed_count == 2


def test_tcp_retransmissions_and_reset_capture() -> None:
    session = read_capture(CASES_DIR / "tcp-retrans-rst.pcap")
    diag = analyze_tcp_performance(session.records)
    assert diag.retransmissions >= 1
    assert diag.duplicate_acks >= 1
    assert diag.resets == 1


def test_truncated_pcap_resilience() -> None:
    session = read_capture(CASES_DIR / "truncated.pcap")
    assert session.packet_count >= 1
    assert session.truncated or len(session.warnings) >= 1


def test_large_capture_parsing_and_analytics() -> None:
    session = read_capture(CASES_DIR / "large-capture.pcap")
    assert session.packet_count == 1500
    analytics = compute_analytics(session.records)
    assert analytics.packet_count == 1500
    assert len(analytics.time_buckets) > 1


def test_live_capture_buffer_bounds_memory_and_spools_full_pcap(tmp_path: Path) -> None:
    session = read_capture(CASES_DIR / "tcp-retrans-rst.pcap")
    buf = LiveCaptureBuffer(max_retained=100)
    try:
        # Append 250 packets across batches (exceeds max_retained=100)
        for _ in range(31):
            buf.append_batch(session.records)
        assert buf.total_packets == 31 * len(session.records)
        assert len(buf.retained_records) == 100  # Bounded in RAM

        out = tmp_path / "full-live.pcap"
        buf.save_to(out)
        reloaded = read_capture(out)
        assert reloaded.packet_count == buf.total_packets  # Full capture preserved on disk
    finally:
        buf.close()
    assert not buf.temp_path.exists()

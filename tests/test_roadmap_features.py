"""Comprehensive tests for all Netrix 1.1, 2.0, 2.5, 3.0, and 3.5 roadmap features."""

from __future__ import annotations

from pathlib import Path

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw

from netrix.core.ai_assistant import (
    AiProviderConfig,
    answer_question,
    explain_tcp_stream,
    natural_language_to_filter,
    summarize_capture,
    summarize_dns_activity,
)
from netrix.core.anomaly_detector import detect_anomalies
from netrix.core.capture_compare import compare_captures
from netrix.core.dns_correlation import correlate_dns
from netrix.core.exporters import export_packets_pcap
from netrix.core.filters import PacketFilter, filter_records
from netrix.core.live_capture import (
    LiveAlertRule,
    evaluate_live_alerts,
    live_capture_availability,
)
from netrix.core.packet_parser import read_capture
from netrix.core.packet_record import CaptureSession, PacketRecord
from netrix.core.protocol_insights import analyze_protocol_insights
from netrix.core.tcp_diagnostics import analyze_tcp_performance
from netrix.core.tcp_stream import follow_tcp_stream, list_tcp_streams
from netrix.core.timeline import build_packet_timeline
from netrix.core.topology import build_network_topology
from netrix.data.settings_repository import SettingsRepository


def _tcp_raw_pkt(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: str,
    seq: int,
    ack: int,
    payload: bytes = b"",
) -> bytes:
    pkt = Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02") / IP(
        src=src_ip, dst=dst_ip
    ) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    if payload:
        pkt = pkt / Raw(load=payload)
    return bytes(pkt)


def _make_tcp_record(
    number: int,
    ts: float,
    src: str,
    dst: str,
    sport: int,
    dport: int,
    flags_int: int,
    flags_str: str,
    seq: int,
    ack: int,
    payload: bytes = b"",
) -> PacketRecord:
    raw = _tcp_raw_pkt(src, dst, sport, dport, flags_str, seq, ack, payload)
    return PacketRecord(
        number=number,
        timestamp=ts,
        source_mac="aa:bb:cc:dd:ee:01",
        destination_mac="aa:bb:cc:dd:ee:02",
        source_ip=src,
        destination_ip=dst,
        network_protocol="IPv4",
        transport="TCP",
        protocol="TCP",
        source_port=sport,
        destination_port=dport,
        length=len(raw),
        captured_length=len(raw),
        info=f"{sport} -> {dport}",
        raw_bytes=raw,
        tcp_flags=flags_int,
        tcp_seq=seq,
        tcp_ack=ack,
        tcp_payload_length=len(payload),
    )


def test_advanced_display_filter_and_bookmarks_in_filters(mixed_records) -> None:
    # Advanced display filter expression
    matched = filter_records(
        mixed_records,
        PacketFilter(expression="tcp.port == 80 and ip.src == 10.0.0.1"),
    )
    assert [r.number for r in matched] == [1, 6]

    # Bookmarked filter
    bm_matched = filter_records(
        mixed_records,
        PacketFilter(bookmarked_only=True),
        bookmarked_numbers={2, 4},
    )
    assert [r.number for r in bm_matched] == [2, 4]

    # Expression with bookmark keyword
    expr_bm = filter_records(
        mixed_records,
        PacketFilter(expression="bookmarked and udp"),
        bookmarked_numbers={3, 4},
    )
    assert [r.number for r in expr_bm] == [3]


def test_bookmarks_persistence(tmp_path: Path) -> None:
    repo = SettingsRepository(tmp_path / "settings.sqlite3")
    capture = tmp_path / "demo.pcap"
    repo.set_bookmark(capture, 5, "Suspicious SYN")
    repo.set_bookmark(capture, 12, "DNS NXDOMAIN")
    assert repo.get_bookmarks(capture) == {5: "Suspicious SYN", 12: "DNS NXDOMAIN"}
    repo.remove_bookmark(capture, 5)
    assert repo.get_bookmarks(capture) == {12: "DNS NXDOMAIN"}
    repo.close()


def test_filtered_pcap_export_roundtrip(tmp_path: Path, mixed_records) -> None:
    tcp_only = [
        _make_tcp_record(1, 1700000000.5, "10.0.0.1", "10.0.0.2", 50000, 80, 0x02, "S", 100, 0),
        _make_tcp_record(2, 1700000001.0, "10.0.0.2", "10.0.0.1", 80, 50000, 0x12, "SA", 200, 101),
    ]
    out_path = tmp_path / "filtered.pcap"
    res = export_packets_pcap(tcp_only, out_path)
    assert res.row_count == 2
    assert out_path.is_file()
    parsed = read_capture(out_path)
    assert parsed.packet_count == 2
    assert parsed.records[0].source_port == 50000


def test_follow_tcp_stream_reassembly() -> None:
    recs = [
        _make_tcp_record(1, 1.0, "10.0.0.1", "10.0.0.2", 51000, 80, 0x02, "S", 1, 0),
        _make_tcp_record(2, 1.01, "10.0.0.2", "10.0.0.1", 80, 51000, 0x12, "SA", 10, 2),
        _make_tcp_record(3, 1.02, "10.0.0.1", "10.0.0.2", 51000, 80, 0x10, "A", 2, 11),
        _make_tcp_record(4, 1.03, "10.0.0.1", "10.0.0.2", 51000, 80, 0x18, "PA", 2, 11, b"GET / HTTP/1.1\r\n"),
        _make_tcp_record(5, 1.04, "10.0.0.2", "10.0.0.1", 80, 51000, 0x18, "PA", 11, 18, b"HTTP/1.1 200 OK\r\n"),
        _make_tcp_record(6, 1.05, "10.0.0.2", "10.0.0.1", 80, 51000, 0x04, "R", 28, 18),
    ]
    stream = follow_tcp_stream(recs, seed_record=recs[3])
    assert stream is not None
    assert stream.client_endpoint == "10.0.0.1:51000"
    assert stream.server_endpoint == "10.0.0.2:80"
    assert b"GET / HTTP/1.1" in stream.client_payload()
    assert b"HTTP/1.1 200 OK" in stream.server_payload()
    assert "GET / HTTP/1.1" in stream.render_text(mode="ascii")
    assert len(list_tcp_streams(recs)) == 1
    explanation = explain_tcp_stream(stream)
    assert "TCP RST" in explanation


def test_dns_correlation_and_intelligence() -> None:
    q = PacketRecord(
        number=1, timestamp=10.0, source_mac=None, destination_mac=None,
        source_ip="10.0.0.1", destination_ip="8.8.8.8",
        network_protocol="IPv4", transport="UDP", protocol="DNS",
        source_port=53000, destination_port=53, length=60, captured_length=60,
        info="Standard query A example.com", raw_bytes=b"",
        dns_query="example.com", dns_query_type=1, dns_is_response=False,
        dns_transaction_id=0x1234,
    )
    r = PacketRecord(
        number=2, timestamp=10.025, source_mac=None, destination_mac=None,
        source_ip="8.8.8.8", destination_ip="10.0.0.1",
        network_protocol="IPv4", transport="UDP", protocol="DNS",
        source_port=53, destination_port=53000, length=80, captured_length=80,
        info="Standard query response A example.com", raw_bytes=b"",
        dns_query="example.com", dns_query_type=1, dns_is_response=True,
        dns_rcode=0, dns_answers=("93.184.216.34",), dns_transaction_id=0x1234,
    )
    q_fail = PacketRecord(
        number=3, timestamp=11.0, source_mac=None, destination_mac=None,
        source_ip="10.0.0.1", destination_ip="8.8.8.8",
        network_protocol="IPv4", transport="UDP", protocol="DNS",
        source_port=53001, destination_port=53, length=60, captured_length=60,
        info="Standard query A missing.invalid", raw_bytes=b"",
        dns_query="missing.invalid", dns_query_type=1, dns_is_response=False,
        dns_transaction_id=0x5678,
    )
    report = correlate_dns([q, r, q_fail])
    assert report.total_queries == 2
    assert report.matched_count == 1
    assert report.unanswered_count == 1
    assert report.avg_rtt_ms == 25.0
    assert report.exchanges[0].status == "Resolved"
    assert report.exchanges[1].status == "Unanswered"


def test_capture_comparison_and_timeline(tmp_path: Path, mixed_records) -> None:
    sess_a = CaptureSession(path=tmp_path / "a.pcap", file_size=100, records=mixed_records[:3])
    sess_b = CaptureSession(path=tmp_path / "b.pcap", file_size=200, records=mixed_records)
    diff = compare_captures(sess_a, sess_b)
    assert diff.packet_delta == len(mixed_records) - 3
    assert any(h.status == "Only in B" for h in diff.host_deltas) or diff.packet_delta > 0

    tl = build_packet_timeline(mixed_records, bookmarked_numbers={1})
    assert len(tl.buckets) >= 1
    assert any(ev.category == "Bookmark" for ev in tl.events)


def test_topology_tcp_diagnostics_and_protocol_insights(mixed_records) -> None:
    topo = build_network_topology(mixed_records)
    assert len(topo.nodes) >= 2
    assert len(topo.edges) >= 1

    # Retransmission + Dup ACK + RST + Slow Handshake
    recs = [
        _make_tcp_record(1, 0.0, "10.0.0.1", "10.0.0.2", 50000, 443, 0x02, "S", 100, 0),
        _make_tcp_record(2, 0.30, "10.0.0.2", "10.0.0.1", 443, 50000, 0x12, "SA", 200, 101),
        _make_tcp_record(3, 0.35, "10.0.0.1", "10.0.0.2", 50000, 443, 0x10, "A", 101, 201),
        _make_tcp_record(4, 0.40, "10.0.0.1", "10.0.0.2", 50000, 443, 0x18, "PA", 101, 201, b"hello"),
        _make_tcp_record(5, 0.45, "10.0.0.1", "10.0.0.2", 50000, 443, 0x18, "PA", 101, 201, b"hello"),
        _make_tcp_record(6, 0.50, "10.0.0.2", "10.0.0.1", 443, 50000, 0x10, "A", 201, 106),
        _make_tcp_record(7, 0.51, "10.0.0.2", "10.0.0.1", 443, 50000, 0x10, "A", 201, 106),
        _make_tcp_record(8, 0.52, "10.0.0.2", "10.0.0.1", 443, 50000, 0x04, "R", 201, 106),
    ]
    tcp_diag = analyze_tcp_performance(recs)
    assert tcp_diag.retransmissions == 1
    assert tcp_diag.duplicate_acks == 1
    assert tcp_diag.resets == 1
    assert tcp_diag.unusual_handshakes == 1

    demo = read_capture(Path("samples/netrix-demo.pcap"))
    insights = analyze_protocol_insights(demo.records)
    assert len(insights.arp_entries) >= 1
    assert insights.ipv6_packets >= 1


def test_anomaly_detection_engine() -> None:
    recs: list[PacketRecord] = []
    # Port scan: 192.168.1.25 -> 192.168.1.100 across 15 ports
    for idx in range(1, 16):
        recs.append(
            _make_tcp_record(
                idx, 100.0 + idx * 0.1, "192.168.1.25", "192.168.1.100",
                40000 + idx, 1000 + idx, 0x02, "S", idx, 0
            )
        )
    # Periodic beaconing: 5 packets every 2.0s
    for i in range(5):
        recs.append(
            _make_tcp_record(
                20 + i, 200.0 + i * 2.0, "192.168.1.50", "203.0.113.10",
                55555, 8443, 0x18, "PA", 100 + i * 5, 1, b"ping!"
            )
        )
    report = detect_anomalies(recs, port_scan_threshold=10, syn_flood_threshold=20)
    categories = {f.category for f in report.findings}
    assert "Port Scan" in categories
    assert "Periodic Communication" in categories
    md = report.to_markdown("test.pcap")
    assert "indicators" in md.lower()


def test_live_capture_helpers_and_ai_assistant(mixed_records) -> None:
    avail, reason = live_capture_availability()
    assert isinstance(avail, bool)
    assert isinstance(reason, str)

    alerts = evaluate_live_alerts(
        mixed_records,
        window_seconds=1.0,
        rules=[LiveAlertRule(name="High rate", min_packets_per_sec=2.0)],
        now_ts=1234.0,
    )
    assert len(alerts) == 1

    expr, _ = natural_language_to_filter("show failed dns queries from 10.0.0.1")
    assert "dns" in expr
    assert "dns.rcode != 0" in expr
    assert "ip.src == 10.0.0.1" in expr

    summary = summarize_capture(mixed_records, capture_name="demo.pcap")
    assert "demo.pcap" in summary
    dns_sum = summarize_dns_activity(mixed_records)
    assert "DNS" in dns_sum
    ans = answer_question("summarize this capture", mixed_records, provider=AiProviderConfig(mode="local"))
    assert "Capture Summary" in ans

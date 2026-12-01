"""Bidirectional conversation aggregation tests."""

from __future__ import annotations

from netrix.core.conversations import (
    Conversation,
    Endpoint,
    build_conversations,
    summarize_conversations,
)
from tests.helpers import make_record


def _tcp(number, src, sport, dst, dport, length, timestamp):
    return make_record(
        number,
        source_ip=src,
        source_port=sport,
        destination_ip=dst,
        destination_port=dport,
        protocol="TCP",
        transport="TCP",
        length=length,
        timestamp=timestamp,
    )


def test_tcp_reverse_traffic_shares_one_conversation() -> None:
    records = [
        _tcp(1, "10.0.0.1", 1000, "10.0.0.2", 80, 100, 10.0),
        _tcp(2, "10.0.0.2", 80, "10.0.0.1", 1000, 200, 12.0),
        _tcp(3, "10.0.0.1", 1000, "10.0.0.2", 80, 50, 14.0),
    ]
    conversations = build_conversations(records)
    assert len(conversations) == 1
    conversation = conversations[0]
    assert conversation.protocol == "TCP"
    assert conversation.endpoint_a.display == "10.0.0.1:1000"
    assert conversation.endpoint_b.display == "10.0.0.2:80"
    assert conversation.packets_a_to_b == 2
    assert conversation.bytes_a_to_b == 150
    assert conversation.packets_b_to_a == 1
    assert conversation.bytes_b_to_a == 200
    assert conversation.total_packets == 3
    assert conversation.total_bytes == 350
    assert conversation.first_timestamp == 10.0
    assert conversation.last_timestamp == 14.0
    assert conversation.duration == 4.0
    assert conversation.packet_numbers == [1, 2, 3]


def test_same_ip_pair_never_merges_across_ports() -> None:
    records = [
        _tcp(1, "10.0.0.1", 1000, "10.0.0.1", 2000, 10, 1.0),
        _tcp(2, "10.0.0.1", 1000, "10.0.0.1", 3000, 10, 2.0),
        _tcp(3, "10.0.0.1", 1001, "10.0.0.1", 2000, 10, 3.0),
    ]
    conversations = build_conversations(records)
    assert len(conversations) == 3
    assert all(len(c.packet_numbers) == 1 for c in conversations)


def test_udp_bidirectional_and_separate_from_tcp() -> None:
    records = [
        make_record(
            1,
            source_ip="10.0.0.1",
            source_port=53000,
            destination_ip="10.0.0.2",
            destination_port=53,
            transport="UDP",
            protocol="DNS",
            length=70,
            timestamp=5.0,
        ),
        make_record(
            2,
            source_ip="10.0.0.2",
            source_port=53,
            destination_ip="10.0.0.1",
            destination_port=53000,
            transport="UDP",
            protocol="DNS",
            length=120,
            timestamp=5.4,
        ),
        _tcp(3, "10.0.0.1", 53000, "10.0.0.2", 53, 90, 6.0),
    ]
    conversations = build_conversations(records)
    assert len(conversations) == 2
    udp = next(c for c in conversations if c.protocol == "UDP")
    assert udp.packets_a_to_b == 1
    assert udp.bytes_a_to_b == 70
    assert udp.packets_b_to_a == 1
    assert udp.bytes_b_to_a == 120
    tcp = next(c for c in conversations if c.protocol == "TCP")
    assert tcp.total_packets == 1


def test_non_port_protocols_group_by_host_pair() -> None:
    records = [
        make_record(
            1,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.9",
            source_port=None,
            destination_port=None,
            transport="ICMP",
            protocol="ICMP",
            length=64,
            timestamp=1.0,
        ),
        make_record(
            2,
            source_ip="10.0.0.9",
            destination_ip="10.0.0.1",
            source_port=None,
            destination_port=None,
            transport="ICMP",
            protocol="ICMP",
            length=64,
            timestamp=1.1,
        ),
        make_record(
            3,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.8",
            source_port=None,
            destination_port=None,
            transport="ICMP",
            protocol="ICMP",
            length=64,
            timestamp=1.2,
        ),
    ]
    conversations = build_conversations(records)
    assert len(conversations) == 2
    grouped = next(c for c in conversations if {c.endpoint_a.address, c.endpoint_b.address} == {"10.0.0.1", "10.0.0.9"})
    assert grouped.protocol == "ICMP"
    assert grouped.endpoint_a.port is None
    assert grouped.total_packets == 2
    assert grouped.packets_a_to_b == 1
    assert grouped.packets_b_to_a == 1


def test_arp_without_ip_uses_mac_addresses() -> None:
    record = make_record(
        1,
        source_ip=None,
        destination_ip=None,
        source_mac="aa:aa:aa:aa:aa:01",
        destination_mac="bb:bb:bb:bb:bb:02",
        transport=None,
        protocol="ARP",
        source_port=None,
        destination_port=None,
        length=42,
    )
    conversations = build_conversations([record])
    assert len(conversations) == 1
    conversation = conversations[0]
    assert conversation.endpoint_a.address == "aa:aa:aa:aa:aa:01"
    assert conversation.endpoint_b.address == "bb:bb:bb:bb:bb:02"
    assert conversation.endpoint_a.address_kind == "mac"
    assert conversation.total_packets == 1


def test_missing_endpoints_do_not_crash() -> None:
    record = make_record(
        1,
        source_ip=None,
        destination_ip=None,
        source_mac=None,
        destination_mac=None,
        source_port=None,
        destination_port=None,
        transport=None,
        protocol="Other",
        length=10,
    )
    conversations = build_conversations([record])
    assert len(conversations) == 1
    assert conversations[0].endpoint_a.address is None
    assert conversations[0].total_packets == 1


def test_conversation_sorting_and_overview() -> None:
    conversations = [
        Conversation(protocol="TCP", endpoint_a=Endpoint("10.0.0.1", 1), endpoint_b=Endpoint("10.0.0.2", 2)),
        Conversation(protocol="UDP", endpoint_a=Endpoint("10.0.0.3", 3), endpoint_b=Endpoint("10.0.0.4", 4)),
    ]
    conversations[0].observe(make_record(1, source_ip="10.0.0.1", source_port=1, destination_ip="10.0.0.2", destination_port=2, length=10, timestamp=1.0))
    conversations[1].observe(make_record(2, source_ip="10.0.0.3", source_port=3, destination_ip="10.0.0.4", destination_port=4, transport="UDP", protocol="UDP", length=20, timestamp=2.0))
    overview = summarize_conversations(conversations)
    assert overview.conversation_count == 2
    assert overview.total_packets == 2
    assert overview.total_bytes == 30
    assert overview.timestamp_range == (1.0, 2.0)
    assert ("TCP", 1) in overview.protocol_counts

    built = build_conversations(
        [
            _tcp(1, "10.0.0.2", 2, "10.0.0.1", 1, 10, 20.0),
            _tcp(2, "10.0.0.2", 2, "10.0.0.1", 1, 10, 10.0),
        ]
    )
    assert built[0].first_timestamp == 10.0
    assert built[0].last_timestamp == 20.0


def test_no_conversations_from_empty_capture() -> None:
    assert build_conversations([]) == []
    overview = summarize_conversations([])
    assert overview.conversation_count == 0
    assert overview.total_packets == 0
    assert overview.timestamp_range == (None, None)

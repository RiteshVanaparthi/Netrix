"""Formatting, hexdump and protocol-classification helpers."""

from __future__ import annotations

import pytest

from netrix.core.formatting import (
    format_bytes,
    format_count,
    format_duration,
    format_endpoint,
    format_iso_utc,
    format_timestamp_utc,
    safe_text,
)
from netrix.core.hexdump import render_hexdump
from netrix.core.protocol_classifier import (
    classify_protocol,
    detect_http,
    dns_rcode_name,
    dns_type_name,
    ether_type_name,
    icmp_type_name,
    tcp_flags_names,
)


def test_utc_timestamp_formatting() -> None:
    assert format_timestamp_utc(0.0) == "00:00:00.000"
    assert format_timestamp_utc(0.0, with_date=True) == "1970-01-01 00:00:00.000"
    assert format_timestamp_utc(None) == "\u2014"
    assert format_timestamp_utc(float("nan")) == "\u2014"
    assert format_iso_utc(0.0) == "1970-01-01T00:00:00.000Z"
    assert format_iso_utc(None) is None
    assert format_iso_utc(float("inf")) is None


def test_duration_formatting() -> None:
    assert format_duration(None) == "\u2014"
    assert format_duration(0.25) == "250 ms"
    assert format_duration(2.5) == "2.50 s"
    assert format_duration(65) == "1m 5s"
    assert format_duration(3665) == "1h 1m"
    assert format_duration(-5) == "0 ms"


def test_byte_and_count_formatting() -> None:
    assert format_bytes(None) == "\u2014"
    assert format_bytes(0) == "0 B"
    assert format_bytes(1023) == "1,023 B"
    assert format_bytes(1024) == "1.0 KB"
    assert format_bytes(1536) == "1.5 KB"
    assert format_bytes(1024 * 1024) == "1.0 MB"
    assert format_count(None) == "\u2014"
    assert format_count(1234567) == "1,234,567"


def test_endpoint_formatting() -> None:
    assert format_endpoint(None) == "\u2014"
    assert format_endpoint("10.0.0.1") == "10.0.0.1"
    assert format_endpoint("10.0.0.1", 80) == "10.0.0.1:80"
    assert format_endpoint("fe80::1", 443) == "[fe80::1]:443"


def test_safe_text_escapes_and_truncates() -> None:
    assert safe_text(None) == "\u2014"
    assert safe_text(b"abc") == "<3 bytes>"
    assert safe_text("line1\r\nline2\ttab") == "line1\\r\\nline2\\ttab"
    assert safe_text("bad\x00char") == "bad?char"
    long_text = "x" * 50
    result = safe_text(long_text, max_length=10)
    assert len(result) == 10
    assert result.endswith("\u2026")


def test_hexdump_layout_and_limit() -> None:
    assert render_hexdump(b"") == "(no captured bytes)"
    dump = render_hexdump(b"ABC")
    lines = dump.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith("00000000  41 42 43")
    assert "|ABC|" in lines[0]
    assert len(lines[0].split("|")[1]) == 3

    limited = render_hexdump(b"A" * 40, max_bytes=16)
    lines = limited.splitlines()
    assert "display limited to 16 of 40 bytes" in lines[-1]
    assert len([line for line in lines if line and not line.startswith("\u2026")]) == 1


def test_detect_http_request_and_response() -> None:
    request = (
        b"POST /submit?x=1 HTTP/1.1\r\nHost: example.org\r\n"
        b"Content-Type: application/json\r\nContent-Length: 4\r\n\r\nbody"
    )
    metadata = detect_http(request)
    assert metadata is not None
    assert metadata.kind == "request"
    assert metadata.method == "POST"
    assert metadata.target == "/submit?x=1"
    assert metadata.version == "1.1"
    assert metadata.header("host") == "example.org"
    assert metadata.header("CONTENT-TYPE") == "application/json"
    assert metadata.body_length == 4
    assert metadata.summary() == "POST /submit?x=1 HTTP/1.1 (Host: example.org)"

    response = b"HTTP/1.1 404 Not Found\r\nServer: demo\r\n\r\n"
    metadata = detect_http(response)
    assert metadata is not None
    assert metadata.kind == "response"
    assert metadata.status_code == 404
    assert metadata.reason == "Not Found"
    assert metadata.summary() == "HTTP/1.1 404 Not Found"


def test_detect_http_rejects_non_http_and_binary() -> None:
    assert detect_http(b"") is None
    assert detect_http(b"\x16\x03\x01\x00\x00binary") is None
    assert detect_http(b"HELLO / HTTP/1.1\r\n\r\n") is None
    assert detect_http(b"GET / HTTP/9.9\r\n\r\n") is None


def test_protocol_name_helpers() -> None:
    assert dns_type_name(1) == "A"
    assert dns_type_name(65) == "HTTPS"
    assert dns_type_name(999) == "TYPE999"
    assert dns_type_name(None) == "?"
    assert dns_rcode_name(0) == "No error"
    assert dns_rcode_name(3) == "Name does not exist"
    assert dns_rcode_name(99) == "RCODE99"
    assert tcp_flags_names(0x12) == "ACK, SYN"
    assert tcp_flags_names(0) == "None"
    assert icmp_type_name(8) == "Echo (ping) request"
    assert icmp_type_name(128, ipv6=True) == "Echo request"
    assert icmp_type_name(250, ipv6=True) == "Type 250"
    assert ether_type_name(0x0800) == "IPv4"
    assert ether_type_name(0x88B5) == "EtherType 0x88b5"


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        (
            dict(network_protocol="ARP", transport=None, source_port=None, destination_port=None, has_dns=False, has_http=False),
            "ARP",
        ),
        (
            dict(network_protocol="IPv4", transport="TCP", source_port=1234, destination_port=80, has_dns=False, has_http=True),
            "HTTP",
        ),
        (
            dict(network_protocol="IPv4", transport="TCP", source_port=1234, destination_port=53, has_dns=True, has_http=False),
            "DNS",
        ),
        (
            dict(network_protocol="IPv6", transport="UDP", source_port=53, destination_port=1234, has_dns=False, has_http=False),
            "DNS",
        ),
        (
            dict(network_protocol="IPv4", transport="UDP", source_port=1234, destination_port=9999, has_dns=False, has_http=False),
            "UDP",
        ),
        (
            dict(network_protocol="IPv4", transport="ICMP", source_port=None, destination_port=None, has_dns=False, has_http=False),
            "ICMP",
        ),
        (
            dict(network_protocol="IPv6", transport=None, source_port=None, destination_port=None, has_dns=False, has_http=False),
            "IPv6",
        ),
        (
            dict(network_protocol="Other", transport=None, source_port=None, destination_port=None, has_dns=False, has_http=False),
            "Other",
        ),
    ],
)
def test_classify_protocol(kwargs, expected: str) -> None:
    assert classify_protocol(**kwargs) == expected

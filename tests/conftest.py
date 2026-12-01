"""Shared fixtures for the Netrix test suite."""

from __future__ import annotations

import pytest

from netrix.core.packet_parser import read_capture
from tests.helpers import SAMPLE_PCAP, make_record


@pytest.fixture()
def record_factory():
    return make_record


@pytest.fixture(scope="session")
def demo_session():
    assert SAMPLE_PCAP.is_file(), "Run scripts/make_sample_capture.py to create samples."
    return read_capture(SAMPLE_PCAP)


@pytest.fixture()
def mixed_records():
    """A small deterministic capture used by filter, analytics and export tests."""
    return [
        make_record(
            1,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.2",
            protocol="TCP",
            transport="TCP",
            source_port=50000,
            destination_port=80,
            length=100,
            info="GET / HTTP/1.1",
        ),
        make_record(
            2,
            source_ip="10.0.0.2",
            destination_ip="10.0.0.1",
            protocol="TCP",
            transport="TCP",
            source_port=80,
            destination_port=50000,
            length=300,
            info="HTTP/1.1 200 OK",
        ),
        make_record(
            3,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.3",
            protocol="UDP",
            transport="UDP",
            source_port=50001,
            destination_port=53,
            length=58,
            info="Standard query A example.org",
        ),
        make_record(
            4,
            source_ip="10.0.0.3",
            destination_ip="10.0.0.1",
            protocol="DNS",
            transport="UDP",
            source_port=53,
            destination_port=50001,
            length=90,
            info="Response: A example.org",
        ),
        make_record(
            5,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.4",
            protocol="ICMP",
            transport="ICMP",
            source_port=None,
            destination_port=None,
            length=64,
            info="Echo (ping) request",
        ),
        make_record(
            6,
            source_ip="10.0.0.1",
            destination_ip="10.0.0.5",
            protocol="HTTP",
            transport="TCP",
            source_port=50002,
            destination_port=80,
            length=500,
            info='GET /a,"quoted" HTTP/1.1',
        ),
    ]

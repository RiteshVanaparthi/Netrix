"""CSV and JSON export correctness, including escaping."""

from __future__ import annotations

import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from netrix.core.analytics import compute_analytics
from netrix.core.conversations import build_conversations
from netrix.core.exporters import (
    CONVERSATION_COLUMNS,
    PACKET_COLUMNS,
    ExportError,
    build_session_report,
    export_conversations_csv,
    export_packets_csv,
    export_session_json,
    write_session_report,
)
from netrix.core.filters import PacketFilter
from netrix.core.packet_record import CaptureSession
from tests.helpers import make_record


def _session(records) -> CaptureSession:
    return CaptureSession(
        path=Path("C:/captures/demo.pcap"),
        file_size=4096,
        records=records,
        link_types=(1,),
        warnings=("A warning with \u201cquotes\u201d",),
        malformed_packets=1,
        parse_seconds=0.25,
    )


def test_packet_csv_round_trips_escaping(tmp_path: Path) -> None:
    records = [
        make_record(1, info='GET /a,"quoted" HTTP/1.1'),
        make_record(
            2,
            timestamp=None,
            source_ip=None,
            destination_ip="10.0.0.2",
            source_mac="aa:aa:aa:aa:aa:01",
            protocol="ARP",
            transport=None,
            source_port=None,
            destination_port=None,
            info="line one, with comma\nline two",
            length=42,
        ),
    ]
    target = tmp_path / "packets.csv"
    result = export_packets_csv(records, target)
    assert result.row_count == 2
    assert result.path == target

    with target.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == list(PACKET_COLUMNS)
    assert rows[1][0] == "1"
    assert rows[1][11] == 'GET /a,"quoted" HTTP/1.1'
    assert rows[2][1] == ""
    assert rows[2][2] == "aa:aa:aa:aa:aa:01"
    assert rows[2][11] == "line one, with comma\nline two"
    assert len(rows) == 3


def test_packet_csv_headers_and_empty_capture(tmp_path: Path) -> None:
    target = tmp_path / "empty.csv"
    result = export_packets_csv([], target)
    assert result.row_count == 0
    with target.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows == [list(PACKET_COLUMNS)]


def test_conversation_csv_columns_and_directions(tmp_path: Path) -> None:
    records = [
        make_record(1, source_ip="10.0.0.1", source_port=1000, destination_ip="10.0.0.2", destination_port=80, length=100, timestamp=1.0),
        make_record(2, source_ip="10.0.0.2", source_port=80, destination_ip="10.0.0.1", destination_port=1000, length=250, timestamp=2.5),
    ]
    conversations = build_conversations(records)
    target = tmp_path / "conversations.csv"
    result = export_conversations_csv(conversations, target)
    assert result.row_count == 1
    with target.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.reader(handle))
    assert rows[0] == list(CONVERSATION_COLUMNS)
    row = dict(zip(rows[0], rows[1]))
    assert row["protocol"] == "TCP"
    assert row["endpoint_a"] == "10.0.0.1:1000"
    assert row["endpoint_b"] == "10.0.0.2:80"
    assert row["packets_a_to_b"] == "1"
    assert row["bytes_a_to_b"] == "100"
    assert row["packets_b_to_a"] == "1"
    assert row["bytes_b_to_a"] == "250"
    assert row["total_packets"] == "2"
    assert row["total_bytes"] == "350"
    assert row["duration_seconds"] == "1.500000"


def test_session_report_is_valid_json_with_expected_sections(mixed_records) -> None:
    session = _session(mixed_records)
    conversations = build_conversations(mixed_records)
    analytics = compute_analytics(mixed_records)
    criteria = PacketFilter(protocol="TCP")
    fixed_time = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    report = build_session_report(
        session,
        visible_records=[record for record in mixed_records if record.protocol == "TCP"],
        conversations=conversations,
        criteria=criteria,
        analytics=analytics,
        conversation_label=None,
        generated_at=fixed_time,
    )
    encoded = json.dumps(report, ensure_ascii=False)
    decoded = json.loads(encoded)
    assert decoded["application"]["name"] == "Netrix"
    assert decoded["generated_at_utc"] == "2026-01-02T03:04:05Z"
    assert decoded["capture"]["file_name"] == "demo.pcap"
    assert decoded["capture"]["packet_count"] == 6
    assert decoded["capture"]["malformed_packets"] == 1
    assert decoded["capture"]["warnings"] == ["A warning with \u201cquotes\u201d"]
    assert decoded["filters"]["active"] is True
    assert decoded["filters"]["criteria"]["protocol"] == "TCP"
    assert decoded["filters"]["visible_packets"] == 2
    assert decoded["summary"]["visible_packet_count"] == 2
    assert decoded["summary"]["visible_total_bytes"] == 400
    assert decoded["summary"]["host_count"] == 5
    assert decoded["conversations"]["total"] == len(conversations)
    assert decoded["conversations"]["truncated"] is False
    assert "payload" not in encoded.lower()


def test_session_report_truncates_conversations(mixed_records) -> None:
    session = _session(mixed_records)
    conversations = build_conversations(mixed_records)
    report = build_session_report(
        session,
        visible_records=mixed_records,
        conversations=conversations,
        criteria=PacketFilter(),
        analytics=compute_analytics(mixed_records),
        max_conversations=1,
    )
    assert report["conversations"]["total"] > 1
    assert report["conversations"]["exported"] == 1
    assert report["conversations"]["truncated"] is True
    assert len(report["conversations"]["rows"]) == 1


def test_write_session_report_file(tmp_path: Path, mixed_records) -> None:
    session = _session(mixed_records)
    target = tmp_path / "session.json"
    result = write_session_report(
        session,
        target,
        visible_records=mixed_records,
        conversations=build_conversations(mixed_records),
        criteria=PacketFilter(),
        analytics=compute_analytics(mixed_records),
        generated_at=datetime(2026, 5, 1, tzinfo=timezone.utc),
    )
    assert target.is_file()
    assert result.row_count == len(build_conversations(mixed_records))
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["capture"]["path"] == str(session.path)
    assert target.read_text(encoding="utf-8").endswith("\n")


def test_export_errors_are_wrapped(tmp_path: Path) -> None:
    directory = tmp_path / "a-directory"
    directory.mkdir()
    with pytest.raises(ExportError):
        export_packets_csv([], directory)
    with pytest.raises(ExportError):
        export_conversations_csv([], directory)
    with pytest.raises(ExportError):
        export_session_json({}, directory)

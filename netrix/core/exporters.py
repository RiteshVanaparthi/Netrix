"""CSV and JSON exports for packets, conversations and session reports."""

from __future__ import annotations

import csv
import json
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from netrix.core.analytics import Analytics
from netrix.core.conversations import Conversation
from netrix.core.filters import PacketFilter
from netrix.core.formatting import format_endpoint, format_iso_utc
from netrix.core.packet_record import CaptureSession, PacketRecord
from netrix.version import __version__

PACKET_COLUMNS: tuple[str, ...] = (
    "packet_number",
    "time_utc",
    "source",
    "destination",
    "protocol",
    "network_protocol",
    "transport",
    "length",
    "captured_length",
    "source_port",
    "destination_port",
    "info",
)

CONVERSATION_COLUMNS: tuple[str, ...] = (
    "protocol",
    "endpoint_a",
    "endpoint_b",
    "packets_a_to_b",
    "bytes_a_to_b",
    "packets_b_to_a",
    "bytes_b_to_a",
    "total_packets",
    "total_bytes",
    "first_seen_utc",
    "last_seen_utc",
    "duration_seconds",
)

LINK_TYPE_NAMES: dict[int, str] = {
    0: "BSD loopback",
    1: "Ethernet",
    101: "Raw IP",
    105: "IEEE 802.11",
    113: "Linux cooked",
    276: "Linux cooked v2",
}


class ExportError(RuntimeError):
    """Raised when an export cannot be written."""


@dataclass(frozen=True, slots=True)
class ExportResult:
    path: Path
    row_count: int


def _packet_row(record: PacketRecord) -> list[object]:
    return [
        record.number,
        format_iso_utc(record.timestamp) or "",
        record.source_ip or record.source_mac or "",
        record.destination_ip or record.destination_mac or "",
        record.protocol,
        record.network_protocol,
        record.transport or "",
        record.length,
        record.captured_length,
        record.source_port if record.source_port is not None else "",
        record.destination_port if record.destination_port is not None else "",
        record.info,
    ]


def export_packets_csv(records: Sequence[PacketRecord], path: str | Path) -> ExportResult:
    destination = Path(path)
    try:
        with destination.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
            writer.writerow(PACKET_COLUMNS)
            for record in records:
                writer.writerow(_packet_row(record))
    except OSError as exc:
        raise ExportError(f"Could not write packet CSV: {exc}") from exc
    return ExportResult(destination, len(records))


def export_conversations_csv(
    conversations: Sequence[Conversation], path: str | Path
) -> ExportResult:
    destination = Path(path)
    try:
        with destination.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
            writer.writerow(CONVERSATION_COLUMNS)
            for conv in conversations:
                writer.writerow(
                    [
                        conv.protocol,
                        format_endpoint(conv.endpoint_a.address, conv.endpoint_a.port),
                        format_endpoint(conv.endpoint_b.address, conv.endpoint_b.port),
                        conv.packets_a_to_b,
                        conv.bytes_a_to_b,
                        conv.packets_b_to_a,
                        conv.bytes_b_to_a,
                        conv.total_packets,
                        conv.total_bytes,
                        format_iso_utc(conv.first_timestamp) or "",
                        format_iso_utc(conv.last_timestamp) or "",
                        f"{conv.duration:.6f}" if conv.duration is not None else "",
                    ]
                )
    except OSError as exc:
        raise ExportError(f"Could not write conversation CSV: {exc}") from exc
    return ExportResult(destination, len(conversations))


def _conversation_dict(conv: Conversation) -> dict[str, object]:
    return {
        "protocol": conv.protocol,
        "endpoint_a": format_endpoint(conv.endpoint_a.address, conv.endpoint_a.port),
        "endpoint_b": format_endpoint(conv.endpoint_b.address, conv.endpoint_b.port),
        "packets_a_to_b": conv.packets_a_to_b,
        "bytes_a_to_b": conv.bytes_a_to_b,
        "packets_b_to_a": conv.packets_b_to_a,
        "bytes_b_to_a": conv.bytes_b_to_a,
        "total_packets": conv.total_packets,
        "total_bytes": conv.total_bytes,
        "first_seen_utc": format_iso_utc(conv.first_timestamp),
        "last_seen_utc": format_iso_utc(conv.last_timestamp),
        "duration_seconds": round(conv.duration, 6) if conv.duration is not None else None,
    }


def build_session_report(
    session: CaptureSession,
    *,
    visible_records: Sequence[PacketRecord],
    conversations: Sequence[Conversation],
    criteria: PacketFilter,
    analytics: Analytics,
    conversation_label: str | None = None,
    generated_at: datetime | None = None,
    max_conversations: int = 1000,
) -> dict[str, object]:
    """Build a JSON-serializable session snapshot (no packet payload contents)."""
    moment = generated_at or datetime.now(tz=timezone.utc)
    generated_text = moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )
    conversation_rows = [
        _conversation_dict(conv)
        for conv in sorted(
            conversations,
            key=lambda conv: (-conv.total_bytes, -conv.total_packets, conv.key),
        )[:max_conversations]
    ]
    return {
        "application": {
            "name": "Netrix",
            "version": __version__,
            "description": "Offline educational network capture analyzer",
        },
        "generated_at_utc": generated_text,
        "capture": {
            "path": str(session.path),
            "file_name": session.file_name,
            "file_size_bytes": session.file_size,
            "packet_count": session.packet_count,
            "timestamped_packet_count": session.timestamped_packet_count,
            "total_bytes": session.total_bytes,
            "first_packet_utc": format_iso_utc(session.first_timestamp),
            "last_packet_utc": format_iso_utc(session.last_timestamp),
            "duration_seconds": round(session.duration, 6)
            if session.duration is not None
            else None,
            "link_types": [
                {
                    "number": link_type,
                    "name": LINK_TYPE_NAMES.get(link_type, f"Link type {link_type}"),
                }
                for link_type in session.link_types
            ],
            "malformed_packets": session.malformed_packets,
            "truncated": session.truncated,
            "warnings": list(session.warnings),
        },
        "filters": {
            "active": criteria.is_active() or bool(conversation_label),
            "criteria": criteria.to_dict(),
            "descriptions": criteria.descriptions(),
            "conversation": conversation_label,
            "visible_packets": len(visible_records),
        },
        "summary": {
            "visible_packet_count": len(visible_records),
            "visible_total_bytes": sum(record.length for record in visible_records),
            "protocols": [
                {"protocol": stat.protocol, "packets": stat.packets, "bytes": stat.bytes}
                for stat in analytics.protocol_stats
            ],
            "host_count": analytics.host_count,
            "top_talkers": [
                {
                    "host": host.host,
                    "packets_sent": host.packets_sent,
                    "bytes_sent": host.bytes_sent,
                    "packets_received": host.packets_received,
                    "bytes_received": host.bytes_received,
                }
                for host in analytics.top_talkers
            ],
            "packet_sizes": [
                {
                    "label": bucket.label,
                    "start": bucket.start,
                    "end": bucket.end,
                    "packets": bucket.packets,
                    "bytes": bucket.bytes,
                }
                for bucket in analytics.size_bins
            ],
            "time_bucket_seconds": analytics.bucket_seconds,
            "time_buckets": [
                {
                    "start_utc": format_iso_utc(bucket.start),
                    "end_utc": format_iso_utc(bucket.end),
                    "packets": bucket.packets,
                    "bytes": bucket.bytes,
                }
                for bucket in analytics.time_buckets
            ],
        },
        "conversations": {
            "total": len(conversations),
            "exported": len(conversation_rows),
            "truncated": len(conversations) > len(conversation_rows),
            "rows": conversation_rows,
        },
    }


def export_session_json(report: dict[str, object], path: str | Path) -> ExportResult:
    destination = Path(path)
    conversation_section = report.get("conversations", {})
    row_count = 0
    if isinstance(conversation_section, dict):
        exported = conversation_section.get("exported", 0)
        if isinstance(exported, int):
            row_count = exported
    try:
        with destination.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
    except OSError as exc:
        raise ExportError(f"Could not write session JSON: {exc}") from exc
    return ExportResult(destination, row_count)


def write_session_report(
    session: CaptureSession,
    path: str | Path,
    *,
    visible_records: Sequence[PacketRecord],
    conversations: Sequence[Conversation],
    criteria: PacketFilter,
    analytics: Analytics,
    conversation_label: str | None = None,
    generated_at: datetime | None = None,
) -> ExportResult:
    report = build_session_report(
        session,
        visible_records=visible_records,
        conversations=conversations,
        criteria=criteria,
        analytics=analytics,
        conversation_label=conversation_label,
        generated_at=generated_at,
    )
    return export_session_json(report, path)


def export_packets_pcap(
    records: Sequence[PacketRecord],
    path: str | Path,
    *,
    default_link_type: int = 1,
) -> ExportResult:
    """Write selected PacketRecords to a standard libpcap (.pcap) file."""
    destination = Path(path)
    link_type = records[0].link_type if records else default_link_type
    snaplen = max((max(len(r.raw_bytes), r.length) for r in records), default=65535)
    snaplen = max(snaplen, 65535)
    try:
        with destination.open("wb") as handle:
            # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen, network
            handle.write(
                struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, link_type)
            )
            for record in records:
                ts = record.timestamp if record.timestamp is not None else 0.0
                if ts < 0:
                    ts = 0.0
                ts_sec = int(ts)
                ts_usec = int(round((ts - ts_sec) * 1_000_000))
                if ts_usec >= 1_000_000:
                    ts_sec += 1
                    ts_usec -= 1_000_000
                payload = record.raw_bytes
                incl_len = len(payload)
                orig_len = max(record.length, incl_len)
                handle.write(struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len))
                handle.write(payload)
    except OSError as exc:
        raise ExportError(f"Could not write PCAP file: {exc}") from exc
    return ExportResult(destination, len(records))

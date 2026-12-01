"""Controller coordination: state, filters, derived data and exports.

The controller is a QObject, but this test never starts the parse worker, so it
does not need a Qt event loop or display.
"""

from __future__ import annotations

from pathlib import Path

from netrix.app.controller import CaptureController
from netrix.core.conversations import build_conversations
from netrix.core.exporters import ExportError
from netrix.core.filters import PacketFilter
from netrix.core.packet_record import CaptureSession
from netrix.data.settings_repository import SettingsRepository
from tests.helpers import make_record


def _controller(tmp_path: Path, records) -> tuple[CaptureController, SettingsRepository]:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    controller = CaptureController(repository)
    session = CaptureSession(
        path=tmp_path / "demo.pcap",
        file_size=2048,
        records=records,
        link_types=(1,),
        parse_seconds=0.1,
    )
    controller._on_loaded(session)
    return controller, repository


def _records():
    return [
        make_record(1, source_ip="10.0.0.1", source_port=50000, destination_ip="10.0.0.2", destination_port=80, protocol="TCP", transport="TCP", length=100, timestamp=1.0),
        make_record(2, source_ip="10.0.0.2", source_port=80, destination_ip="10.0.0.1", destination_port=50000, protocol="TCP", transport="TCP", length=200, timestamp=2.0),
        make_record(3, source_ip="10.0.0.1", source_port=50001, destination_ip="10.0.0.3", destination_port=53, protocol="UDP", transport="UDP", length=70, timestamp=3.0),
        make_record(4, source_ip="10.0.0.1", source_port=50002, destination_ip="10.0.0.4", destination_port=80, protocol="HTTP", transport="TCP", length=500, timestamp=4.0),
    ]


def test_controller_initial_state_and_recent_files(tmp_path: Path) -> None:
    controller, repository = _controller(tmp_path, _records())
    try:
        assert controller.session is not None
        assert controller.filtered_indices == [0, 1, 2, 3]
        assert controller.visible_records == controller.session.records
        assert controller.conversation_label is None
        assert controller.has_conversation_filter is False
        assert [recent.path.name for recent in controller.recent_files()] == ["demo.pcap"]
        assert [protocol for protocol, _count in controller.protocol_options] == [
            "TCP",
            "HTTP",
            "UDP",
        ]
    finally:
        repository.close()


def test_controller_filtering_and_analytics_cache(tmp_path: Path) -> None:
    controller, repository = _controller(tmp_path, _records())
    try:
        first = controller.analytics
        assert first.packet_count == 4
        controller.set_filter(PacketFilter(protocol="TCP"))
        assert controller.filtered_indices == [0, 1]
        assert controller.filter.is_active()
        second = controller.analytics
        assert second is not first
        assert second.packet_count == 2
        assert second.total_bytes == 300

        controller.set_filter(PacketFilter(search="HTTP"))
        assert controller.filtered_indices == [3]
        assert controller.analytics.packet_count == 1

        controller.clear_filters()
        assert controller.filtered_indices == [0, 1, 2, 3]
        assert len(controller.filter_descriptions) == 0
    finally:
        repository.close()


def test_controller_conversation_filter(tmp_path: Path) -> None:
    controller, repository = _controller(tmp_path, _records())
    try:
        conversations = build_conversations(controller.session.records)
        tcp = next(
            conversation
            for conversation in conversations
            if conversation.protocol == "TCP" and conversation.total_packets == 2
        )
        controller.select_conversation(tcp)
        assert controller.has_conversation_filter is True
        assert controller.filtered_indices == [0, 1]
        assert controller.conversation_label is not None
        assert "TCP:" in controller.conversation_label
        assert any("conversation =" in item for item in controller.filter_descriptions)

        controller.set_filter(PacketFilter(destination_port=80))
        assert controller.filtered_indices == [0]

        controller.clear_conversation_filter()
        assert controller.has_conversation_filter is False
        assert controller.filtered_indices == [0, 3]
        assert controller.conversation_label is None

        controller.clear_filters()
        assert controller.filtered_indices == [0, 1, 2, 3]
    finally:
        repository.close()


def test_controller_exports_and_close(tmp_path: Path) -> None:
    controller, repository = _controller(tmp_path, _records())
    try:
        controller.set_filter(PacketFilter(protocol="TCP"))
        packets_csv = tmp_path / "packets.csv"
        conversations_csv = tmp_path / "conversations.csv"
        session_json = tmp_path / "session.json"
        assert controller.export_packets_csv(packets_csv).row_count == 2
        assert controller.export_conversations_csv(conversations_csv).row_count > 0
        assert controller.export_session_json(session_json).row_count > 0
        assert packets_csv.is_file()
        assert conversations_csv.is_file()
        assert session_json.is_file()

        controller.close_capture()
        assert controller.session is None
        assert controller.filtered_indices == []
        assert controller.conversations == []
        try:
            controller.export_packets_csv(tmp_path / "nope.csv")
        except ExportError:
            pass
        else:
            raise AssertionError("expected ExportError without a session")
    finally:
        repository.close()


def test_controller_preferences_are_clamped(tmp_path: Path) -> None:
    controller, repository = _controller(tmp_path, _records())
    try:
        controller.set_max_packets(10)
        assert controller.max_packets == 1_000
        controller.set_max_packets(2_000_000)
        assert controller.max_packets == 1_000_000
        controller.set_theme("light")
        assert controller.get_theme() == "light"
    finally:
        repository.close()

"""Application controller: capture lifecycle, filters and exports.

The UI renders state from this controller; packet parsing and analysis stay in
:mod:`netrix.core`. The controller owns the parse worker and all derived views
of the active capture.
"""

from __future__ import annotations

import logging
from pathlib import Path

from PySide6.QtCore import QObject, Signal

from netrix.app.config import DEFAULT_MAX_PACKETS, MAX_MAX_PACKETS, MIN_MAX_PACKETS
from netrix.app.worker import CaptureWorker
from netrix.core.analytics import Analytics, compute_analytics
from netrix.core.conversations import Conversation, build_conversations
from netrix.core.exporters import (
    ExportError,
    ExportResult,
    export_conversations_csv,
    export_packets_csv,
    export_packets_pcap,
    write_session_report,
)
from netrix.core.filters import PacketFilter, filter_indices, protocol_options
from netrix.core.packet_record import CaptureSession, PacketRecord
from netrix.data.settings_repository import RecentFile, SettingsRepository

LOGGER = logging.getLogger(__name__)


class CaptureController(QObject):
    """Coordinates capture loading, active filters and derived data."""

    loading_started = Signal(str)
    loading_progress = Signal(int, str)
    capture_loaded = Signal(object)
    capture_closed = Signal()
    loading_failed = Signal(str)
    loading_cancelled = Signal()
    filter_changed = Signal()
    bookmarks_changed = Signal()
    recent_changed = Signal()
    busy_changed = Signal(bool)

    def __init__(
        self,
        repository: SettingsRepository,
        *,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._repository = repository
        self._session: CaptureSession | None = None
        self._worker: CaptureWorker | None = None
        self._filter = PacketFilter()
        self._conversation_numbers: frozenset[int] | None = None
        self._conversation_label: str | None = None
        self._bookmarks: dict[int, str] = {}
        self._filtered_indices: list[int] = []
        self._conversations: list[Conversation] = []
        self._analytics_cache: Analytics | None = None

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------
    @property
    def repository(self) -> SettingsRepository:
        return self._repository

    @property
    def session(self) -> CaptureSession | None:
        return self._session

    @property
    def is_busy(self) -> bool:
        return self._worker is not None

    @property
    def filter(self) -> PacketFilter:
        return self._filter

    @property
    def conversation_label(self) -> str | None:
        return self._conversation_label

    @property
    def has_conversation_filter(self) -> bool:
        return self._conversation_numbers is not None

    @property
    def filtered_indices(self) -> list[int]:
        return self._filtered_indices

    @property
    def visible_records(self) -> list[PacketRecord]:
        if self._session is None:
            return []
        return [self._session.records[index] for index in self._filtered_indices]

    @property
    def conversations(self) -> list[Conversation]:
        return self._conversations

    @property
    def protocol_options(self) -> list[tuple[str, int]]:
        if self._session is None:
            return []
        return protocol_options(self._session.records)

    @property
    def analytics(self) -> Analytics:
        if self._analytics_cache is None:
            self._analytics_cache = compute_analytics(self.visible_records)
        return self._analytics_cache

    @property
    def filter_descriptions(self) -> list[str]:
        descriptions = self._filter.descriptions()
        if self._conversation_label:
            descriptions.append(f"conversation = {self._conversation_label}")
        return descriptions

    @property
    def max_packets(self) -> int:
        value = self._repository.get_max_packets()
        return max(MIN_MAX_PACKETS, min(MAX_MAX_PACKETS, value or DEFAULT_MAX_PACKETS))

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------
    def load_capture(self, path: str | Path) -> None:
        if self._worker is not None:
            self.loading_failed.emit("A capture is already being parsed. Please wait.")
            return
        candidate = Path(path)
        worker = CaptureWorker(candidate, max_packets=self.max_packets, parent=self)
        worker.progress.connect(self._on_progress)
        worker.succeeded.connect(self._on_loaded)
        worker.failed.connect(self._on_failed)
        worker.cancelled.connect(self._on_cancelled)
        worker.finished.connect(self._on_worker_finished)
        self._worker = worker
        self._repository.set_last_directory(candidate.parent)
        self.loading_started.emit(str(candidate))
        self.busy_changed.emit(True)
        worker.start()

    def cancel_loading(self) -> None:
        if self._worker is not None:
            self._worker.cancel()
            self.loading_progress.emit(0, "Cancelling\u2026")

    def close_capture(self) -> None:
        if self._worker is not None:
            self.cancel_loading()
            return
        if self._session is None:
            return
        self._session = None
        self._conversations = []
        self._filtered_indices = []
        self._analytics_cache = None
        self._filter = PacketFilter()
        self._conversation_numbers = None
        self._conversation_label = None
        self._bookmarks = {}
        self.capture_closed.emit()
        self.bookmarks_changed.emit()
        self.filter_changed.emit()

    def shutdown(self) -> None:
        worker = self._worker
        if worker is None:
            return
        worker.cancel()
        if not worker.wait(5_000):
            worker.terminate()
            worker.wait(1_000)
        self._worker = None

    def _on_progress(self, percent: int, message: str) -> None:
        self.loading_progress.emit(percent, message)

    def _on_loaded(self, session: CaptureSession) -> None:
        self._session = session
        self._conversations = build_conversations(session.records)
        self._filter = PacketFilter()
        self._conversation_numbers = None
        self._conversation_label = None
        self._analytics_cache = None
        try:
            self._bookmarks = self._repository.get_bookmarks(session.path)
        except Exception:
            self._bookmarks = {}
        self._filtered_indices = list(range(len(session.records)))
        try:
            self._repository.add_recent(session.path)
        except Exception:
            LOGGER.warning("Could not update recent capture history.")
        self.busy_changed.emit(False)
        self.recent_changed.emit()
        self.capture_loaded.emit(session)
        self.bookmarks_changed.emit()
        self.filter_changed.emit()

    def _on_failed(self, message: str) -> None:
        self.busy_changed.emit(False)
        self.loading_failed.emit(message)

    def _on_cancelled(self) -> None:
        self.busy_changed.emit(False)
        self.loading_cancelled.emit()

    def _on_worker_finished(self) -> None:
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.deleteLater()

    # ------------------------------------------------------------------
    # Filters
    # ------------------------------------------------------------------
    def set_filter(self, criteria: PacketFilter) -> None:
        if self._session is None:
            return
        self._filter = criteria
        self._recompute()

    def clear_filters(self) -> None:
        if self._session is None:
            return
        self._filter = PacketFilter()
        self._conversation_numbers = None
        self._conversation_label = None
        self._recompute()

    def select_conversation(self, conversation: Conversation) -> None:
        if self._session is None:
            return
        self._conversation_numbers = frozenset(conversation.packet_numbers)
        self._conversation_label = (
            f"{conversation.protocol}: {conversation.endpoint_a.display} "
            f"\u2194 {conversation.endpoint_b.display}"
        )
        self._recompute()

    def clear_conversation_filter(self) -> None:
        if self._conversation_numbers is None:
            return
        self._conversation_numbers = None
        self._conversation_label = None
        self._recompute()

    def _recompute(self) -> None:
        if self._session is None:
            self._filtered_indices = []
        else:
            self._filtered_indices = filter_indices(
                self._session.records,
                self._filter,
                allowed_numbers=self._conversation_numbers,
                bookmarked_numbers=set(self._bookmarks),
            )
        self._analytics_cache = None
        self.filter_changed.emit()

    # ------------------------------------------------------------------
    # Packet bookmarks
    # ------------------------------------------------------------------
    @property
    def bookmarks(self) -> dict[int, str]:
        return dict(self._bookmarks)

    def is_bookmarked(self, packet_number: int) -> bool:
        return packet_number in self._bookmarks

    def bookmark_note(self, packet_number: int) -> str:
        return self._bookmarks.get(packet_number, "")

    def toggle_bookmark(self, packet_number: int, note: str = "") -> bool:
        if self._session is None:
            return False
        if packet_number in self._bookmarks:
            self._bookmarks.pop(packet_number, None)
            self._repository.remove_bookmark(self._session.path, packet_number)
            added = False
        else:
            self._bookmarks[packet_number] = note
            self._repository.set_bookmark(self._session.path, packet_number, note)
            added = True
        self.bookmarks_changed.emit()
        if self._filter.bookmarked_only or "bookmark" in self._filter.expression.casefold():
            self._recompute()
        return added

    def set_bookmark_note(self, packet_number: int, note: str) -> None:
        if self._session is None:
            return
        self._bookmarks[packet_number] = note
        self._repository.set_bookmark(self._session.path, packet_number, note)
        self.bookmarks_changed.emit()
        if self._filter.bookmarked_only or "bookmark" in self._filter.expression.casefold():
            self._recompute()

    def remove_bookmark(self, packet_number: int) -> None:
        if self._session is None or packet_number not in self._bookmarks:
            return
        self._bookmarks.pop(packet_number, None)
        self._repository.remove_bookmark(self._session.path, packet_number)
        self.bookmarks_changed.emit()
        if self._filter.bookmarked_only or "bookmark" in self._filter.expression.casefold():
            self._recompute()

    # ------------------------------------------------------------------
    # Recent files and preferences
    # ------------------------------------------------------------------
    def recent_files(self) -> list[RecentFile]:
        return self._repository.recent_files()

    def remove_recent(self, path: str | Path) -> None:
        self._repository.remove_recent(path)
        self.recent_changed.emit()

    def clear_recent(self) -> None:
        self._repository.clear_recent()
        self.recent_changed.emit()

    def get_theme(self) -> str:
        return self._repository.get_theme()

    def set_theme(self, theme: str) -> None:
        self._repository.set_theme(theme)

    def set_max_packets(self, value: int) -> None:
        self._repository.set_max_packets(
            max(MIN_MAX_PACKETS, min(MAX_MAX_PACKETS, int(value)))
        )

    def last_directory(self) -> Path | None:
        return self._repository.get_last_directory()

    # ------------------------------------------------------------------
    # Exports
    # ------------------------------------------------------------------
    def export_packets_csv(self, path: str | Path) -> ExportResult:
        if self._session is None:
            raise ExportError("Open a capture before exporting packets.")
        return export_packets_csv(self.visible_records, path)

    def export_packets_pcap(self, path: str | Path) -> ExportResult:
        if self._session is None:
            raise ExportError("Open a capture before exporting packets.")
        link_type = self._session.link_types[0] if self._session.link_types else 1
        return export_packets_pcap(
            self.visible_records, path, default_link_type=link_type
        )

    def export_conversations_csv(self, path: str | Path) -> ExportResult:
        if self._session is None:
            raise ExportError("Open a capture before exporting conversations.")
        return export_conversations_csv(self._conversations, path)

    def export_session_json(self, path: str | Path) -> ExportResult:
        if self._session is None:
            raise ExportError("Open a capture before exporting a session report.")
        return write_session_report(
            self._session,
            path,
            visible_records=self.visible_records,
            conversations=self._conversations,
            criteria=self._filter,
            analytics=self.analytics,
            conversation_label=self._conversation_label,
        )

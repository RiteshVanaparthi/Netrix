"""Capture workspace: packet table, filters and inspector."""

from __future__ import annotations

from dataclasses import replace

from PySide6.QtCore import QPoint, QTimer, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTableView,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from netrix.core.display_filter import validate_display_filter
from netrix.core.filters import PacketFilter
from netrix.core.formatting import format_bytes, format_count, format_duration, format_timestamp_utc
from netrix.core.packet_record import CaptureSession
from netrix.ui.models.packet_table_model import COLUMN_WIDTHS, PacketTableModel
from netrix.ui.widgets.common import ElidedLabel, EmptyState, StatCard
from netrix.ui.widgets.filter_panel import FilterPanel
from netrix.ui.widgets.packet_inspector import PacketInspector


class CaptureView(QWidget):
    open_requested = Signal()
    close_requested = Signal()
    filters_changed = Signal(object)
    clear_filters_requested = Signal()
    export_packets_requested = Signal()
    export_pcap_requested = Signal()
    export_conversations_requested = Signal()
    export_session_requested = Signal()
    follow_tcp_stream_requested = Signal(object)
    bookmark_toggle_requested = Signal(int)
    bookmark_note_requested = Signal(int)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._session: CaptureSession | None = None
        self._updating_controls = False
        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(260)
        self._search_timer.timeout.connect(self._emit_filters)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 14)
        outer.setSpacing(9)

        # Header ---------------------------------------------------------
        header = QHBoxLayout()
        header.setSpacing(10)
        title_box = QVBoxLayout()
        title_box.setContentsMargins(0, 0, 0, 0)
        title_box.setSpacing(1)
        self._file_name = ElidedLabel("No capture loaded")
        self._file_name.setObjectName("PageTitle")
        self._path_label = ElidedLabel("Open a PCAP or PCAPNG file to begin.")
        self._path_label.setObjectName("Muted")
        self._meta_label = QLabel("")
        self._meta_label.setObjectName("Muted")
        title_box.addWidget(self._file_name)
        title_box.addWidget(self._path_label)
        header.addLayout(title_box, 1)
        header.addWidget(self._meta_label)
        outer.addLayout(header)

        # Summary strip --------------------------------------------------
        cards = QHBoxLayout()
        cards.setSpacing(8)
        self._packet_card = StatCard("Total packets", "\u2014")
        self._visible_card = StatCard("Visible packets", "\u2014")
        self._bytes_card = StatCard("Bytes on wire", "\u2014")
        self._duration_card = StatCard("Capture span", "\u2014")
        self._size_card = StatCard("File size", "\u2014")
        for card in (
            self._packet_card,
            self._visible_card,
            self._bytes_card,
            self._duration_card,
            self._size_card,
        ):
            cards.addWidget(card)
        outer.addLayout(cards)

        # Toolbar --------------------------------------------------------
        toolbar = QFrame()
        toolbar.setObjectName("Toolbar")
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(9, 7, 9, 7)
        toolbar_layout.setSpacing(7)
        self._open_button = QPushButton("Open\u2026")
        self._open_button.setObjectName("SecondaryButton")
        self._open_button.clicked.connect(self.open_requested.emit)
        self._close_button = QPushButton("Close")
        self._close_button.setObjectName("GhostButton")
        self._close_button.clicked.connect(self.close_requested.emit)
        self.search = QLineEdit()
        self.search.setObjectName("SearchField")
        self.search.setPlaceholderText("Search all visible packet fields\u2026")
        self.search.setClearButtonEnabled(True)
        self.search.setMinimumWidth(260)
        self.search.textChanged.connect(self._on_search_text)
        self._filter_button = QPushButton("Filters")
        self._filter_button.setCheckable(True)
        self._filter_button.toggled.connect(self._toggle_filter_panel)
        self._filter_clear = QPushButton("Clear")
        self._filter_clear.setObjectName("GhostButton")
        self._filter_clear.clicked.connect(self.clear_filters_requested.emit)
        self._export_button = QToolButton()
        self._export_button.setText("Export \u25be")
        self._export_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        export_menu = QMenu(self._export_button)
        self._export_packets_action = export_menu.addAction("Filtered packets to CSV\u2026")
        self._export_packets_action.triggered.connect(self.export_packets_requested.emit)
        self._export_pcap_action = export_menu.addAction("Filtered packets to PCAP\u2026")
        self._export_pcap_action.triggered.connect(self.export_pcap_requested.emit)
        self._export_conversations_action = export_menu.addAction("Conversations to CSV\u2026")
        self._export_conversations_action.triggered.connect(self.export_conversations_requested.emit)
        self._export_session_action = export_menu.addAction("Session summary to JSON\u2026")
        self._export_session_action.triggered.connect(self.export_session_requested.emit)
        self._export_button.setMenu(export_menu)

        self._follow_stream_btn = QPushButton("Follow TCP")
        self._follow_stream_btn.setObjectName("SecondaryButton")
        self._follow_stream_btn.setEnabled(False)
        self._follow_stream_btn.setToolTip("Reconstruct and view the TCP stream of the selected packet.")
        self._follow_stream_btn.clicked.connect(self._emit_follow_stream)

        self._bookmark_btn = QPushButton("\u2605 Bookmark")
        self._bookmark_btn.setObjectName("GhostButton")
        self._bookmark_btn.setEnabled(False)
        self._bookmark_btn.setToolTip("Bookmark or unbookmark the selected packet.")
        self._bookmark_btn.clicked.connect(self._emit_toggle_bookmark)

        self._bookmark_filter_btn = QPushButton("Bookmarked")
        self._bookmark_filter_btn.setCheckable(True)
        self._bookmark_filter_btn.setObjectName("GhostButton")
        self._bookmark_filter_btn.setToolTip("Show only bookmarked packets.")
        self._bookmark_filter_btn.toggled.connect(self._emit_filters)

        toolbar_layout.addWidget(self._open_button)
        toolbar_layout.addWidget(self._close_button)
        toolbar_layout.addSpacing(4)
        toolbar_layout.addWidget(self.search, 1)
        toolbar_layout.addWidget(self._filter_button)
        toolbar_layout.addWidget(self._bookmark_filter_btn)
        toolbar_layout.addWidget(self._filter_clear)
        toolbar_layout.addWidget(self._follow_stream_btn)
        toolbar_layout.addWidget(self._bookmark_btn)
        toolbar_layout.addStretch(1)
        self._counts_label = QLabel("")
        self._counts_label.setObjectName("Muted")
        toolbar_layout.addWidget(self._counts_label)
        toolbar_layout.addWidget(self._export_button)
        outer.addWidget(toolbar)

        # Advanced Display Filter bar ------------------------------------
        expr_bar = QFrame()
        expr_bar.setObjectName("Toolbar")
        expr_layout = QHBoxLayout(expr_bar)
        expr_layout.setContentsMargins(9, 5, 9, 5)
        expr_layout.setSpacing(8)
        expr_label = QLabel("Display filter:")
        expr_label.setObjectName("Muted")
        self.display_filter = QLineEdit()
        self.display_filter.setObjectName("SearchField")
        self.display_filter.setPlaceholderText(
            "e.g. tcp.port == 443 and ip.src == 192.168.1.10  |  dns.qname contains example.com  |  bookmarked"
        )
        self.display_filter.setClearButtonEnabled(True)
        self.display_filter.textChanged.connect(self._on_display_filter_text)
        self.display_filter.returnPressed.connect(self._emit_filters)
        self._expr_status = QLabel("")
        self._expr_status.setObjectName("WarningBadge")
        self._expr_status.hide()
        self._apply_expr_btn = QPushButton("Apply")
        self._apply_expr_btn.setObjectName("SecondaryButton")
        self._apply_expr_btn.clicked.connect(self._emit_filters)

        self._preset_button = QToolButton()
        self._preset_button.setText("Presets \u25be")
        self._preset_button.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        preset_menu = QMenu(self._preset_button)
        for label, expr in (
            ("TCP SYN packets", "tcp.flags.syn == true"),
            ("TCP Resets (RST)", "tcp.flags.rst == true"),
            ("Failed DNS lookups", "dns and dns.rcode != 0"),
            ("HTTPS (port 443)", "tcp.port == 443"),
            ("HTTP traffic", "http"),
            ("Large frames (> 1000 B)", "frame.len > 1000"),
            ("Bookmarked packets", "bookmarked"),
        ):
            act = preset_menu.addAction(f"{label}  ({expr})")
            act.triggered.connect(lambda _=False, e=expr: self.set_display_filter(e))
        self._preset_button.setMenu(preset_menu)

        expr_layout.addWidget(expr_label)
        expr_layout.addWidget(self.display_filter, 1)
        expr_layout.addWidget(self._expr_status)
        expr_layout.addWidget(self._preset_button)
        expr_layout.addWidget(self._apply_expr_btn)
        outer.addWidget(expr_bar)

        # Capture notes / active filters --------------------------------
        self._warning_banner = QFrame()
        self._warning_banner.setObjectName("Banner")
        warning_layout = QHBoxLayout(self._warning_banner)
        warning_layout.setContentsMargins(10, 6, 10, 6)
        warning_layout.setSpacing(8)
        warning_badge = QLabel("CAPTURE NOTES")
        warning_badge.setObjectName("WarningBadge")
        self._warning_text = ElidedLabel("")
        self._warning_text.setObjectName("Muted")
        warning_layout.addWidget(warning_badge)
        warning_layout.addWidget(self._warning_text, 1)
        self._warning_banner.hide()
        outer.addWidget(self._warning_banner)

        self._filter_banner = QFrame()
        self._filter_banner.setObjectName("Banner")
        filter_banner_layout = QHBoxLayout(self._filter_banner)
        filter_banner_layout.setContentsMargins(10, 6, 10, 6)
        filter_banner_layout.setSpacing(8)
        filter_label = QLabel("FILTERS ACTIVE")
        filter_label.setObjectName("Badge")
        self._filter_summary = ElidedLabel("")
        self._filter_summary.setObjectName("Muted")
        filter_clear_banner = QPushButton("Clear all")
        filter_clear_banner.setObjectName("GhostButton")
        filter_clear_banner.clicked.connect(self.clear_filters_requested.emit)
        filter_banner_layout.addWidget(filter_label)
        filter_banner_layout.addWidget(self._filter_summary, 1)
        filter_banner_layout.addWidget(filter_clear_banner)
        self._filter_banner.hide()
        outer.addWidget(self._filter_banner)

        # Filter panel ---------------------------------------------------
        self.filter_panel = FilterPanel()
        self.filter_panel.criteria_changed.connect(self._on_panel_criteria)
        self.filter_panel.clear_requested.connect(self.clear_filters_requested.emit)
        self.filter_panel.hide()
        outer.addWidget(self.filter_panel)

        # Packet table + inspector --------------------------------------
        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        self._splitter = splitter

        self._table = QTableView()
        self._model = PacketTableModel(self._table)
        self._table.setModel(self._model)
        self._table.setSortingEnabled(True)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setShowGrid(False)
        self._table.setWordWrap(False)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(25)
        self._table.horizontalHeader().setHighlightSections(False)
        self._table.horizontalHeader().setStretchLastSection(True)
        self._table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self._table.horizontalHeader().setSectionResizeMode(
            len(COLUMN_WIDTHS) - 1, QHeaderView.ResizeMode.Stretch
        )
        for column, width in enumerate(COLUMN_WIDTHS[:-1]):
            self._table.setColumnWidth(column, width)
        self._table.setMinimumHeight(170)
        self._table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self._table.customContextMenuRequested.connect(self._show_context_menu)
        self._table.selectionModel().currentRowChanged.connect(self._on_current_row_changed)
        self._table.doubleClicked.connect(self._focus_inspector)

        self._table_stack = QStackedWidget()
        self._table_stack.addWidget(self._table)
        self._clear_button_empty = QPushButton("Clear filters")
        self._clear_button_empty.setObjectName("SecondaryButton")
        self._clear_button_empty.clicked.connect(self.clear_filters_requested.emit)
        self._empty_state = EmptyState(
            "No packets in this capture",
            "The file loaded successfully but contains no packet records.",
            action=self._clear_button_empty,
        )
        self._table_stack.addWidget(self._empty_state)

        self.inspector = PacketInspector()
        splitter.addWidget(self._table_stack)
        splitter.addWidget(self.inspector)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([460, 275])
        outer.addWidget(splitter, 1)

        self._set_session_controls_enabled(False)
        self._model.set_records([], [])

    # ------------------------------------------------------------------
    # Session wiring
    # ------------------------------------------------------------------
    def set_session(
        self,
        session: CaptureSession,
        protocol_options: list[tuple[str, int]],
    ) -> None:
        self._session = session
        self._file_name.setText(session.file_name)
        self._path_label.setText(str(session.path))
        link_types = ", ".join(f"link {value}" for value in session.link_types) or "unknown link"
        self._meta_label.setText(
            f"Parsed in {session.parse_seconds:.2f}s \u00b7 {link_types}"
        )
        self._packet_card.set_value(format_count(session.packet_count))
        self._bytes_card.set_value(format_bytes(session.total_bytes))
        self._duration_card.set_value(format_duration(session.duration))
        if session.first_timestamp is not None and session.last_timestamp is not None:
            self._duration_card.setToolTip(
                f"{format_timestamp_utc(session.first_timestamp, with_date=True)} \u2192 "
                f"{format_timestamp_utc(session.last_timestamp, with_date=True)} UTC"
            )
        else:
            self._duration_card.setToolTip("No packet timestamps are available.")
        self._size_card.set_value(format_bytes(session.file_size))
        self.filter_panel.set_protocol_options(protocol_options)

        warnings = list(session.warnings)
        if session.truncated and not any("Packet limit" in warning for warning in warnings):
            warnings.append("The configured packet limit was reached.")
        if warnings:
            summary = warnings[0]
            if len(warnings) > 1:
                summary += f"  (+{len(warnings) - 1} more)"
            self._warning_text.setText(summary)
            self._warning_banner.setToolTip("\n".join(warnings))
            self._warning_banner.show()
        else:
            self._warning_banner.hide()

        self._updating_controls = True
        self.search.clear()
        self.display_filter.clear()
        self._bookmark_filter_btn.setChecked(False)
        self._expr_status.hide()
        self.filter_panel.set_criteria(PacketFilter())
        self._updating_controls = False
        self._model.set_records(session.records, list(range(len(session.records))), reset_sort=True)
        self._set_session_controls_enabled(True)
        self._apply_filter_visuals(PacketFilter(), None, len(session.records))
        if session.packet_count:
            self._table_stack.setCurrentWidget(self._table)
            self._table.selectRow(0)
        else:
            self._empty_state.set_title("No packets in this capture")
            self._empty_state.set_message(
                "The capture file is valid, but it contains no packet records."
            )
            self._empty_state.set_action_visible(False)
            self._table_stack.setCurrentWidget(self._empty_state)

    def clear_capture(self) -> None:
        self._session = None
        self._model.clear()
        self.inspector.clear()
        self._file_name.setText("No capture loaded")
        self._path_label.setText("Open a PCAP or PCAPNG file to begin.")
        self._meta_label.setText("")
        for card in (
            self._packet_card,
            self._visible_card,
            self._bytes_card,
            self._duration_card,
            self._size_card,
        ):
            card.set_value("\u2014")
        self._warning_banner.hide()
        self._filter_banner.hide()
        self.filter_panel.hide()
        self._filter_button.setChecked(False)
        self._filter_button.setText("Filters")
        self._counts_label.setText("")
        self._visible_card.set_value("\u2014")
        self._table_stack.setCurrentWidget(self._empty_state)
        self._set_session_controls_enabled(False)

    def apply_filter_results(
        self,
        indices: list[int],
        criteria: PacketFilter,
        conversation_label: str | None,
    ) -> None:
        if self._session is None:
            return
        current_record = self._current_record()
        previous_number = current_record.number if current_record is not None else None
        self._model.update_filter(indices)
        self._updating_controls = True
        if self.search.text() != criteria.search:
            self.search.setText(criteria.search)
        if self.display_filter.text() != criteria.expression:
            self.display_filter.setText(criteria.expression)
        self._bookmark_filter_btn.setChecked(criteria.bookmarked_only)
        self.filter_panel.set_criteria(criteria)
        self._updating_controls = False
        self._apply_filter_visuals(criteria, conversation_label, len(indices))
        if not indices:
            self.inspector.clear()
            self._table_stack.setCurrentWidget(self._empty_state)
            return
        self._table_stack.setCurrentWidget(self._table)
        row = self._model.row_for_packet_number(previous_number) if previous_number else -1
        if row >= 0:
            self._table.selectRow(row)
        elif self._table.selectionModel().currentIndex().isValid():
            self.inspector.set_packet(self._model.record_at(self._table.currentIndex().row()))
        else:
            self.inspector.clear()

    def _apply_filter_visuals(
        self,
        criteria: PacketFilter,
        conversation_label: str | None,
        visible_count: int,
    ) -> None:
        total = self._session.packet_count if self._session else 0
        self._visible_card.set_value(format_count(visible_count))
        self._counts_label.setText(f"{visible_count:,} of {total:,} packets")
        descriptions = criteria.descriptions()
        if conversation_label:
            descriptions.insert(0, conversation_label)
        active = bool(descriptions)
        if active:
            self._filter_summary.setText("  \u00b7  ".join(descriptions))
            self._filter_banner.show()
        else:
            self._filter_banner.hide()
        count = len(descriptions)
        self._filter_button.setText(f"Filters ({count})" if count else "Filters")
        self._filter_clear.setEnabled(active)
        if visible_count == 0:
            self._empty_state.set_title("No matching packets" if active else "No packets in this capture")
            self._empty_state.set_message(
                "No packets match the active filters. Clear them to see the full capture."
                if active
                else "The capture file is valid, but it contains no packet records."
            )
            self._empty_state.set_action_visible(active)

    def _set_session_controls_enabled(self, enabled: bool) -> None:
        for widget in (
            self.search,
            self.display_filter,
            self._preset_button,
            self._apply_expr_btn,
            self._filter_button,
            self._bookmark_filter_btn,
            self._filter_clear,
            self._close_button,
            self._export_button,
            self.filter_panel,
        ):
            widget.setEnabled(enabled)
        if not enabled:
            self._follow_stream_btn.setEnabled(False)
            self._bookmark_btn.setEnabled(False)
        if enabled:
            self._filter_clear.setEnabled(
                self.filter_panel.build_criteria().is_active()
                or bool(self.display_filter.text().strip())
                or self._bookmark_filter_btn.isChecked()
            )
        for action in (
            self._export_packets_action,
            self._export_pcap_action,
            self._export_conversations_action,
            self._export_session_action,
        ):
            action.setEnabled(enabled)

    # ------------------------------------------------------------------
    # Filter interaction
    # ------------------------------------------------------------------
    def _on_search_text(self, text: str) -> None:
        if self._updating_controls or self._session is None:
            return
        self._search_timer.start()

    def _on_panel_criteria(self, criteria: PacketFilter) -> None:
        if self._updating_controls or self._session is None:
            return
        self._emit_filters()

    def _on_display_filter_text(self, text: str) -> None:
        err = validate_display_filter(text) if text.strip() else None
        if err:
            self._expr_status.setText(err)
            self._expr_status.show()
        else:
            self._expr_status.hide()
            if not self._updating_controls and self._session is not None:
                self._search_timer.start()

    def _emit_filters(self) -> None:
        if self._updating_controls or self._session is None:
            return
        expr = self.display_filter.text().strip()
        if expr and validate_display_filter(expr) is not None:
            return
        criteria = replace(
            self.filter_panel.build_criteria().with_search(self.search.text()),
            expression=expr,
            bookmarked_only=self._bookmark_filter_btn.isChecked(),
        )
        self.filters_changed.emit(criteria)

    def set_display_filter(self, expression: str) -> None:
        self.display_filter.setText(expression)
        self._emit_filters()

    def set_bookmarks(self, bookmarks: dict[int, str]) -> None:
        self._model.set_bookmarks(bookmarks)

    def select_packet_number(self, packet_number: int) -> bool:
        row = self._model.row_for_packet_number(packet_number)
        if row < 0:
            return False
        self._table.selectRow(row)
        self._table.scrollTo(self._model.index(row, 0))
        return True

    def _emit_follow_stream(self) -> None:
        record = self._current_record()
        if record is not None and record.is_tcp:
            self.follow_tcp_stream_requested.emit(record)

    def _emit_toggle_bookmark(self) -> None:
        record = self._current_record()
        if record is not None:
            self.bookmark_toggle_requested.emit(record.number)

    def _show_context_menu(self, pos: QPoint) -> None:
        record = self._current_record()
        if record is None:
            return
        menu = QMenu(self)
        if record.is_tcp:
            follow_act = menu.addAction("Follow TCP Stream\u2026")
            follow_act.triggered.connect(lambda: self.follow_tcp_stream_requested.emit(record))
        toggle_bm = menu.addAction("Toggle Bookmark (\u2605)")
        toggle_bm.triggered.connect(lambda: self.bookmark_toggle_requested.emit(record.number))
        note_bm = menu.addAction("Edit Bookmark Note\u2026")
        note_bm.triggered.connect(lambda: self.bookmark_note_requested.emit(record.number))
        menu.exec(self._table.viewport().mapToGlobal(pos))

    def _toggle_filter_panel(self, visible: bool) -> None:
        self.filter_panel.setVisible(visible)
        if visible:
            self.filter_panel.source_ip.setFocus()

    def focus_search(self) -> None:
        self.search.setFocus()
        self.search.selectAll()

    def current_packet(self):
        return self._current_record()

    def _current_record(self):
        index = self._table.currentIndex()
        if not index.isValid():
            return None
        return self._model.record_at(index.row())

    def _on_current_row_changed(self, current, previous) -> None:
        if not current.isValid():
            self.inspector.clear()
            self._follow_stream_btn.setEnabled(False)
            self._bookmark_btn.setEnabled(False)
            return
        record = self._model.record_at(current.row())
        self.inspector.set_packet(record)
        self._follow_stream_btn.setEnabled(bool(record and record.is_tcp))
        self._bookmark_btn.setEnabled(record is not None)

    def _focus_inspector(self, index) -> None:
        self.inspector.focus_bytes()

    # ------------------------------------------------------------------
    # Presentation
    # ------------------------------------------------------------------
    def set_theme(self, theme: str) -> None:
        self._model.set_theme(theme)

    def show_filters(self, visible: bool) -> None:
        self._filter_button.setChecked(visible)
        self.filter_panel.setVisible(visible)

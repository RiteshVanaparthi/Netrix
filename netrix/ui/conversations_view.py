"""Conversation list with directional totals and packet filtering."""

from __future__ import annotations

from PySide6.QtCore import QSortFilterProxyModel, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QStackedWidget,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from netrix.core.conversations import (
    Conversation,
    ConversationOverview,
    summarize_conversations,
)
from netrix.core.formatting import format_bytes, format_count
from netrix.ui.models.conversation_table_model import (
    COLUMN_WIDTHS,
    ConversationTableModel,
)
from netrix.ui.widgets.common import EmptyState, StatCard


class ConversationsView(QWidget):
    filter_conversation_requested = Signal(object)
    clear_filter_requested = Signal()
    export_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._overview: ConversationOverview | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 18, 22, 16)
        outer.setSpacing(10)

        heading = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        title = QLabel("Conversations")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "TCP and UDP are grouped by transport plus the two unordered IP:port endpoints. "
            "Reverse traffic shares the conversation; endpoints sharing only an IP are kept apart."
        )
        subtitle.setObjectName("PageSubtitle")
        subtitle.setWordWrap(True)
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        heading.addLayout(title_box, 1)
        self._export_button = QPushButton("Export CSV\u2026")
        self._export_button.setObjectName("SecondaryButton")
        self._export_button.clicked.connect(self.export_requested.emit)
        heading.addWidget(self._export_button)
        outer.addLayout(heading)

        cards = QHBoxLayout()
        cards.setSpacing(8)
        self._count_card = StatCard("Conversations", "\u2014")
        self._transport_card = StatCard("Transport groups", "\u2014")
        self._packets_card = StatCard("Packets grouped", "\u2014")
        self._bytes_card = StatCard("Bytes grouped", "\u2014")
        for card in (
            self._count_card,
            self._transport_card,
            self._packets_card,
            self._bytes_card,
        ):
            cards.addWidget(card)
        outer.addLayout(cards)

        self._banner = QFrame()
        self._banner.setObjectName("Banner")
        banner_layout = QHBoxLayout(self._banner)
        banner_layout.setContentsMargins(10, 6, 10, 6)
        banner_layout.setSpacing(8)
        badge = QLabel("CONVERSATION FILTER")
        badge.setObjectName("Badge")
        self._banner_text = QLabel("")
        self._banner_text.setObjectName("Muted")
        self._banner_text.setWordWrap(True)
        clear = QPushButton("Clear")
        clear.setObjectName("GhostButton")
        clear.clicked.connect(self.clear_filter_requested.emit)
        banner_layout.addWidget(badge)
        banner_layout.addWidget(self._banner_text, 1)
        banner_layout.addWidget(clear)
        self._banner.hide()
        outer.addWidget(self._banner)

        action_row = QHBoxLayout()
        self._filter_button = QPushButton("Filter packets to selection")
        self._filter_button.setObjectName("SecondaryButton")
        self._filter_button.setEnabled(False)
        self._filter_button.clicked.connect(self._emit_selected)
        self._clear_button = QPushButton("Clear conversation filter")
        self._clear_button.setObjectName("GhostButton")
        self._clear_button.setEnabled(False)
        self._clear_button.clicked.connect(self.clear_filter_requested.emit)
        rule = QLabel(
            "Non-port protocols (ICMP, ARP, others) are grouped by protocol and unordered host "
            "pair. Directional totals use the A/B endpoint order shown."
        )
        rule.setObjectName("Muted")
        rule.setWordWrap(True)
        action_row.addWidget(self._filter_button)
        action_row.addWidget(self._clear_button)
        action_row.addStretch(1)
        outer.addLayout(action_row)
        outer.addWidget(rule)

        self._stack = QStackedWidget()
        outer.addWidget(self._stack, 1)

        self._model = ConversationTableModel(self)
        self._proxy = QSortFilterProxyModel(self)
        self._proxy.setSourceModel(self._model)
        self._proxy.setSortRole(Qt.ItemDataRole.UserRole)
        self._proxy.setDynamicSortFilter(True)
        self._table = QTableView()
        self._table.setModel(self._proxy)
        self._table.setSortingEnabled(True)
        self._table.sortByColumn(9, Qt.SortOrder.AscendingOrder)
        self._table.setAlternatingRowColors(True)
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.setShowGrid(False)
        self._table.setWordWrap(False)
        self._table.verticalHeader().setVisible(False)
        self._table.verticalHeader().setDefaultSectionSize(25)
        self._table.horizontalHeader().setHighlightSections(False)
        self._table.horizontalHeader().setStretchLastSection(False)
        self._table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for column, width in enumerate(COLUMN_WIDTHS):
            self._table.setColumnWidth(column, width)
        self._table.doubleClicked.connect(self._on_double_clicked)
        self._table.selectionModel().selectionChanged.connect(self._update_button_state)
        self._stack.addWidget(self._table)

        self._empty = EmptyState(
            "No conversations found",
            "This capture contains no packets that can be grouped into conversations. "
            "Open another capture to compare endpoints.",
        )
        self._stack.addWidget(self._empty)
        self._stack.setCurrentWidget(self._empty)

    def set_conversations(self, conversations: list[Conversation]) -> None:
        self._overview = summarize_conversations(conversations)
        self._model.set_conversations(conversations)
        self._count_card.set_value(format_count(self._overview.conversation_count))
        transport_mix = "  \u00b7  ".join(
            f"{name} {count:,}" for name, count in self._overview.protocol_counts[:3]
        )
        self._transport_card.set_value(transport_mix or "\u2014")
        self._packets_card.set_value(format_count(self._overview.total_packets))
        self._bytes_card.set_value(format_bytes(self._overview.total_bytes))
        self._export_button.setEnabled(True)
        if conversations:
            self._stack.setCurrentWidget(self._table)
        else:
            self._stack.setCurrentWidget(self._empty)
        self._filter_button.setEnabled(False)
        self._clear_button.setEnabled(False)
        self._table.clearSelection()

    def clear_conversations(self) -> None:
        self._overview = None
        self._model.set_conversations([])
        for card in (
            self._count_card,
            self._transport_card,
            self._packets_card,
            self._bytes_card,
        ):
            card.set_value("\u2014")
        self._export_button.setEnabled(False)
        self._banner.hide()
        self._filter_button.setEnabled(False)
        self._clear_button.setEnabled(False)
        self._stack.setCurrentWidget(self._empty)

    def set_active_filter(self, label: str | None) -> None:
        if label:
            self._banner_text.setText(label)
            self._banner.show()
            self._clear_button.setEnabled(True)
        else:
            self._banner.hide()
            self._clear_button.setEnabled(False)

    def _selected_conversation(self) -> Conversation | None:
        indexes = self._table.selectionModel().selectedRows()
        if not indexes:
            return None
        source = self._proxy.mapToSource(indexes[0])
        return self._model.conversation_at(source.row())

    def _update_button_state(self, *args) -> None:
        self._filter_button.setEnabled(self._selected_conversation() is not None)

    def _emit_selected(self) -> None:
        conversation = self._selected_conversation()
        if conversation is not None:
            self.filter_conversation_requested.emit(conversation)

    def _on_double_clicked(self, index) -> None:
        conversation = self._selected_conversation()
        if conversation is not None:
            self.filter_conversation_requested.emit(conversation)

    def set_theme(self, theme: str) -> None:
        self._model.set_theme(theme)

"""Conversation table model."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QColor, QFont

from netrix.core.conversations import Conversation
from netrix.core.formatting import format_duration, format_timestamp_utc

COLUMNS = (
    "Protocol",
    "Endpoint A",
    "Endpoint B",
    "A \u2192 B Pkts",
    "A \u2192 B Bytes",
    "B \u2192 A Pkts",
    "B \u2192 A Bytes",
    "Total Pkts",
    "Total Bytes",
    "First Seen (UTC)",
    "Last Seen (UTC)",
    "Duration",
)

COLUMN_WIDTHS = (78, 175, 175, 92, 100, 92, 100, 82, 92, 118, 118, 88)


class ConversationTableModel(QAbstractTableModel):
    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._conversations: list[Conversation] = []
        self._theme = "dark"
        self._mono_font = QFont("Cascadia Mono", 9)
        self._mono_font.setStyleHint(QFont.StyleHint.Monospace)

    def set_conversations(self, conversations: list[Conversation]) -> None:
        self.beginResetModel()
        self._conversations = list(conversations)
        self.endResetModel()

    def conversation_at(self, row: int) -> Conversation | None:
        if 0 <= row < len(self._conversations):
            return self._conversations[row]
        return None

    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._conversations)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        conversation = self.conversation_at(index.row())
        if conversation is None:
            return None
        column = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display(conversation, column)
        if role == Qt.ItemDataRole.UserRole:
            return self._sort_value(conversation, column)
        if role == Qt.ItemDataRole.TextAlignmentRole:
            if column >= 3:
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        if role == Qt.ItemDataRole.FontRole and column in (3, 4, 5, 6, 7, 8, 9, 10, 11):
            return self._mono_font
        if role == Qt.ItemDataRole.ToolTipRole:
            return (
                f"{conversation.protocol} conversation\n"
                f"Endpoint A: {conversation.endpoint_a.display}\n"
                f"Endpoint B: {conversation.endpoint_b.display}\n"
                "Directional totals use the displayed A/B endpoint order.\n"
                "Double-click to filter the packet list to this conversation."
            )
        if role == Qt.ItemDataRole.ForegroundRole:
            if column == 0:
                color = {
                    "dark": {
                        "TCP": "#2dd4bf",
                        "UDP": "#fbbf24",
                        "ICMP": "#f472b6",
                        "ARP": "#fb923c",
                    },
                    "light": {
                        "TCP": "#0f766e",
                        "UDP": "#a16207",
                        "ICMP": "#be185d",
                        "ARP": "#c2410c",
                    },
                }.get(self._theme, {}).get(conversation.protocol)
                if color:
                    return QColor(color)
        return None

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            if 0 <= section < len(COLUMNS):
                return COLUMNS[section]
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.ToolTipRole:
            if section in (1, 2):
                return "Endpoint A is the lexicographically smaller IP:port pair."
            if section in (3, 4, 5, 6):
                return "Directional totals from A to B or B to A."
        return None

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        if self._conversations:
            self.dataChanged.emit(
                self.index(0, 0),
                self.index(len(self._conversations) - 1, 0),
                [Qt.ItemDataRole.ForegroundRole],
            )

    @staticmethod
    def _display(conversation: Conversation, column: int) -> str:
        if column == 0:
            return conversation.protocol
        if column == 1:
            return conversation.endpoint_a.display
        if column == 2:
            return conversation.endpoint_b.display
        if column == 3:
            return f"{conversation.packets_a_to_b:,}"
        if column == 4:
            return f"{conversation.bytes_a_to_b:,}"
        if column == 5:
            return f"{conversation.packets_b_to_a:,}"
        if column == 6:
            return f"{conversation.bytes_b_to_a:,}"
        if column == 7:
            return f"{conversation.total_packets:,}"
        if column == 8:
            return f"{conversation.total_bytes:,}"
        if column == 9:
            return format_timestamp_utc(conversation.first_timestamp, with_date=True)
        if column == 10:
            return format_timestamp_utc(conversation.last_timestamp, with_date=True)
        if column == 11:
            return format_duration(conversation.duration)
        return ""

    @staticmethod
    def _sort_value(conversation: Conversation, column: int):
        if column == 0:
            return conversation.protocol.casefold()
        if column == 1:
            return conversation.endpoint_a.sort_key
        if column == 2:
            return conversation.endpoint_b.sort_key
        if column == 3:
            return conversation.packets_a_to_b
        if column == 4:
            return conversation.bytes_a_to_b
        if column == 5:
            return conversation.packets_b_to_a
        if column == 6:
            return conversation.bytes_b_to_a
        if column == 7:
            return conversation.total_packets
        if column == 8:
            return conversation.total_bytes
        if column == 9:
            return conversation.first_timestamp if conversation.first_timestamp is not None else float("inf")
        if column == 10:
            return conversation.last_timestamp if conversation.last_timestamp is not None else float("inf")
        if column == 11:
            return conversation.duration if conversation.duration is not None else float("inf")
        return ""

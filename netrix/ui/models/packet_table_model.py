"""Efficient Qt table model for capture packets."""

from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QColor, QFont

from netrix.core.formatting import format_timestamp_utc
from netrix.core.packet_record import PacketRecord


COLUMNS = (
    "#",
    "Time (UTC)",
    "Source",
    "Destination",
    "Protocol",
    "Length",
    "Src Port",
    "Dst Port",
    "Info",
)

COLUMN_WIDTHS = (64, 112, 160, 160, 82, 74, 74, 74, 360)

_PROTOCOL_COLORS = {
    "dark": {
        "TCP": "#2dd4bf",
        "UDP": "#fbbf24",
        "DNS": "#60a5fa",
        "HTTP": "#a78bfa",
        "ICMP": "#f472b6",
        "ICMPv6": "#f472b6",
        "ARP": "#fb923c",
    },
    "light": {
        "TCP": "#0f766e",
        "UDP": "#a16207",
        "DNS": "#1d4ed8",
        "HTTP": "#6d28d9",
        "ICMP": "#be185d",
        "ICMPv6": "#be185d",
        "ARP": "#c2410c",
    },
}


class PacketTableModel(QAbstractTableModel):
    """Displays a filtered index list without copying packet records."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._records: list[PacketRecord] = []
        self._indices: list[int] = []
        self._bookmarks: dict[int, str] = {}
        self._sort_column = 0
        self._sort_order = Qt.SortOrder.AscendingOrder
        self._theme = "dark"
        self._mono_font = QFont("Cascadia Mono", 9)
        self._mono_font.setStyleHint(QFont.StyleHint.Monospace)

    # ------------------------------------------------------------------
    # Data updates
    # ------------------------------------------------------------------
    def set_records(
        self,
        records: list[PacketRecord],
        indices: list[int],
        *,
        reset_sort: bool = False,
    ) -> None:
        self.beginResetModel()
        self._records = records
        self._indices = list(indices)
        if reset_sort:
            self._sort_column = 0
            self._sort_order = Qt.SortOrder.AscendingOrder
        self._apply_sort()
        self.endResetModel()

    def update_filter(self, indices: list[int]) -> None:
        self.beginResetModel()
        self._indices = list(indices)
        self._apply_sort()
        self.endResetModel()

    def clear(self) -> None:
        self.beginResetModel()
        self._records = []
        self._indices = []
        self.endResetModel()

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        if self._indices:
            top_left = self.index(0, 4)
            bottom_right = self.index(len(self._indices) - 1, 4)
            self.dataChanged.emit(top_left, bottom_right, [Qt.ItemDataRole.ForegroundRole])

    def set_bookmarks(self, bookmarks: dict[int, str]) -> None:
        self._bookmarks = dict(bookmarks)
        if self._indices:
            top_left = self.index(0, 0)
            bottom_right = self.index(len(self._indices) - 1, 0)
            self.dataChanged.emit(
                top_left,
                bottom_right,
                [Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.ToolTipRole],
            )

    # ------------------------------------------------------------------
    # Qt model API
    # ------------------------------------------------------------------
    def rowCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(self._indices)

    def columnCount(self, parent=QModelIndex()) -> int:  # noqa: N802
        return 0 if parent.isValid() else len(COLUMNS)

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        try:
            record = self._records[self._indices[index.row()]]
        except IndexError:
            return None
        column = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return self._display(record, column)
        if role == Qt.ItemDataRole.ToolTipRole:
            return self._tooltip(record)
        if role == Qt.ItemDataRole.TextAlignmentRole:
            if column in (0, 5, 6, 7):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        if role == Qt.ItemDataRole.FontRole and column in (1, 5, 6, 7):
            return self._mono_font
        if role == Qt.ItemDataRole.ForegroundRole and column == 4:
            color = _PROTOCOL_COLORS.get(self._theme, {}).get(record.protocol)
            if color:
                return QColor(color)
        if role == Qt.ItemDataRole.UserRole:
            return record.number
        return None

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole):  # noqa: N802
        if orientation != Qt.Orientation.Horizontal:
            return None
        if role == Qt.ItemDataRole.DisplayRole and 0 <= section < len(COLUMNS):
            return COLUMNS[section]
        if role == Qt.ItemDataRole.TextAlignmentRole:
            if section in (0, 5, 6, 7):
                return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        if role == Qt.ItemDataRole.ToolTipRole:
            if section == 1:
                return "Packet timestamp displayed in UTC. Missing timestamps show a dash."
            if section == 8:
                return "Concise protocol summary"
        return None

    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        if not 0 <= column < len(COLUMNS):
            return
        if len(self._indices) == 0:
            self._sort_column = column
            self._sort_order = order
            return
        persistent = self.persistentIndexList()
        old_record_positions = [
            self._indices[index.row()] if 0 <= index.row() < len(self._indices) else None
            for index in persistent
        ]
        self.layoutAboutToBeChanged.emit()
        self._sort_column = column
        self._sort_order = order
        self._apply_sort()
        row_lookup = {record_index: row for row, record_index in enumerate(self._indices)}
        new_persistent = []
        for old_index, record_position in zip(persistent, old_record_positions):
            new_row = row_lookup.get(record_position, 0)
            new_persistent.append(self.index(new_row, old_index.column()))
        self.changePersistentIndexList(persistent, new_persistent)
        self.layoutChanged.emit()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def record_at(self, row: int) -> PacketRecord | None:
        if not 0 <= row < len(self._indices):
            return None
        try:
            return self._records[self._indices[row]]
        except IndexError:
            return None

    def row_for_packet_number(self, packet_number: int) -> int:
        for row, record_index in enumerate(self._indices):
            record = self._records[record_index]
            if record.number == packet_number:
                return row
        return -1

    def _display(self, record: PacketRecord, column: int) -> str:
        if column == 0:
            if record.number in self._bookmarks:
                return f"\u2605 {record.number}"
            return str(record.number)
        if column == 1:
            return format_timestamp_utc(record.timestamp)
        if column == 2:
            return record.display_source
        if column == 3:
            return record.display_destination
        if column == 4:
            return record.protocol
        if column == 5:
            return str(record.length)
        if column == 6:
            return str(record.source_port) if record.source_port is not None else ""
        if column == 7:
            return str(record.destination_port) if record.destination_port is not None else ""
        if column == 8:
            return record.info
        return ""

    def _tooltip(self, record: PacketRecord) -> str:
        time_text = format_timestamp_utc(record.timestamp, with_date=True)
        parts = [
            f"Packet {record.number} \u00b7 {record.protocol}",
            f"Time (UTC): {time_text}",
            f"Source: {record.display_source}"
            + (f" port {record.source_port}" if record.source_port is not None else ""),
            f"Destination: {record.display_destination}"
            + (
                f" port {record.destination_port}"
                if record.destination_port is not None
                else ""
            ),
            f"Length: {record.length:,} bytes on wire ({record.captured_length:,} captured)",
        ]
        if record.info:
            parts.append(record.info)
        if record.number in self._bookmarks:
            note = self._bookmarks[record.number]
            parts.append(f"\u2605 Bookmarked: {note}" if note else "\u2605 Bookmarked")
        return "\n".join(parts)

    def _sort_value(self, record: PacketRecord, column: int):
        if column == 0:
            return record.number
        if column == 1:
            return record.timestamp
        if column == 2:
            return record.display_source.casefold()
        if column == 3:
            return record.display_destination.casefold()
        if column == 4:
            return record.protocol.casefold()
        if column == 5:
            return record.length
        if column == 6:
            return record.source_port
        if column == 7:
            return record.destination_port
        return record.info.casefold()

    def _apply_sort(self) -> None:
        if not self._indices:
            return
        column = self._sort_column
        descending = self._sort_order == Qt.SortOrder.DescendingOrder
        present: list[int] = []
        missing: list[int] = []
        for record_index in self._indices:
            value = self._sort_value(self._records[record_index], column)
            if value is None:
                missing.append(record_index)
            else:
                present.append(record_index)
        present.sort(
            key=lambda record_index: self._sort_value(self._records[record_index], column),
            reverse=descending,
        )
        self._indices = present + missing

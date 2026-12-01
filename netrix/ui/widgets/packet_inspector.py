"""Packet inspector: protocol layer tree and safe hex/ASCII view."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QGuiApplication, QTextCursor
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from netrix.core.hexdump import render_hexdump
from netrix.core.packet_parser import PacketParser
from netrix.core.packet_record import PacketRecord
from netrix.ui.widgets.common import EmptyState, ElidedLabel


class PacketInspector(QFrame):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("Inspector")
        self._parser = PacketParser()
        self._record: PacketRecord | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(12, 10, 12, 12)
        outer.setSpacing(7)

        header = QHBoxLayout()
        header.setSpacing(8)
        self._title = QLabel("No packet selected")
        self._title.setObjectName("SectionTitle")
        self._subtitle = QLabel("Select a packet to inspect its protocol layers and bytes.")
        self._subtitle.setObjectName("Muted")
        self._copy_details = QPushButton("Copy details")
        self._copy_details.setObjectName("GhostButton")
        self._copy_details.setEnabled(False)
        self._copy_details.clicked.connect(self._copy_layer_text)
        self._copy_hex = QPushButton("Copy hex")
        self._copy_hex.setObjectName("GhostButton")
        self._copy_hex.setEnabled(False)
        self._copy_hex.clicked.connect(self._copy_hex_text)
        header.addWidget(self._title)
        header.addWidget(self._subtitle, 1)
        header.addWidget(self._copy_details)
        header.addWidget(self._copy_hex)
        outer.addLayout(header)

        self._stack = QStackedWidget()
        outer.addWidget(self._stack, 1)

        self._empty = EmptyState(
            "Nothing selected",
            "Choose a packet above to see its decoded layers and a safe hexadecimal view "
            "of the captured bytes.",
        )
        self._stack.addWidget(self._empty)

        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        self._tree = QTreeWidget()
        self._tree.setColumnCount(2)
        self._tree.setHeaderLabels(["Field", "Value"])
        self._tree.setRootIsDecorated(True)
        self._tree.setAlternatingRowColors(False)
        self._tree.setUniformRowHeights(True)
        self._tree.setAnimated(False)
        self._tree.header().setStretchLastSection(True)
        self._tree.setColumnWidth(0, 190)
        self._tree.setMinimumWidth(240)

        self._hex = QPlainTextEdit()
        self._hex.setObjectName("HexView")
        self._hex.setReadOnly(True)
        self._hex.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self._hex.setMinimumWidth(300)
        self._hex.setFont(QFont("Cascadia Mono", 9))
        self._hex.setPlaceholderText("Captured bytes are shown as hexadecimal and ASCII.")

        splitter.addWidget(self._tree)
        splitter.addWidget(self._hex)
        splitter.setSizes([420, 560])
        content_layout.addWidget(splitter)
        self._stack.addWidget(content)
        self._stack.setCurrentWidget(self._empty)

    def set_packet(self, record: PacketRecord | None) -> None:
        self._record = record
        if record is None:
            self.clear()
            return
        self._title.setText(f"Packet {record.number}  \u00b7  {record.protocol}")
        self._subtitle.setText(
            f"{record.length:,} bytes \u00b7 {record.captured_length:,} captured"
        )
        self._copy_details.setEnabled(True)
        self._copy_hex.setEnabled(bool(record.raw_bytes))
        self._tree.clear()
        try:
            layers = self._parser.describe(record)
        except Exception:
            layers = ()
        for layer in layers:
            top = QTreeWidgetItem([layer.name, ""])
            font = top.font(0)
            font.setWeight(QFont.Weight.DemiBold)
            top.setFont(0, font)
            top.setFirstColumnSpanned(False)
            for key, value in layer.fields:
                child = QTreeWidgetItem([key, value])
                child.setToolTip(1, value)
                top.addChild(child)
            self._tree.addTopLevelItem(top)
            top.setExpanded(True)
        if self._tree.topLevelItemCount() == 0:
            placeholder = QTreeWidgetItem(["No decoded layers", "Raw bytes are still available."])
            self._tree.addTopLevelItem(placeholder)
        self._hex.setPlainText(render_hexdump(record.raw_bytes))
        self._hex.moveCursor(QTextCursor.MoveOperation.Start)
        self._stack.setCurrentIndex(1)

    def focus_bytes(self) -> None:
        self._hex.setFocus()

    def clear(self) -> None:
        self._record = None
        self._tree.clear()
        self._hex.clear()
        self._title.setText("No packet selected")
        self._subtitle.setText("Select a packet to inspect its protocol layers and bytes.")
        self._copy_details.setEnabled(False)
        self._copy_hex.setEnabled(False)
        self._stack.setCurrentWidget(self._empty)

    def _layer_text(self) -> str:
        if self._record is None:
            return ""
        try:
            layers = self._parser.describe(self._record)
        except Exception:
            return f"Packet {self._record.number}: layer details unavailable"
        lines = [f"Packet {self._record.number} \u00b7 {self._record.protocol}"]
        for layer in layers:
            lines.append("")
            lines.append(layer.name)
            for key, value in layer.fields:
                lines.append(f"  {key}: {value}")
        return "\n".join(lines)

    def _copy_layer_text(self) -> None:
        text = self._layer_text()
        if text:
            QGuiApplication.clipboard().setText(text)

    def _copy_hex_text(self) -> None:
        if self._record is None:
            return
        QGuiApplication.clipboard().setText(render_hexdump(self._record.raw_bytes))

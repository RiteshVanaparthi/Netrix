"""Structured filter editor with AND semantics."""

from __future__ import annotations

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from netrix.core.filters import PacketFilter


class FilterPanel(QFrame):
    criteria_changed = Signal(object)
    clear_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("FilterPanel")
        self._updating = False
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.setInterval(280)
        self._timer.timeout.connect(self._emit_criteria)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(8)

        grid = QGridLayout()
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(6)

        self.protocol = QComboBox()
        self.source_ip = QLineEdit()
        self.destination_ip = QLineEdit()
        self.source_port = self._port_spin()
        self.destination_port = self._port_spin()
        self.min_length = self._length_spin()
        self.max_length = self._length_spin()

        self.source_ip.setPlaceholderText("e.g. 192.168.1.")
        self.destination_ip.setPlaceholderText("e.g. 10.0.0.5")
        self.source_ip.setClearButtonEnabled(True)
        self.destination_ip.setClearButtonEnabled(True)

        grid.addWidget(self._field("Protocol", self.protocol), 0, 0)
        grid.addWidget(self._field("Source IP contains", self.source_ip), 0, 1)
        grid.addWidget(self._field("Destination IP contains", self.destination_ip), 0, 2)
        grid.addWidget(self._field("Source port", self.source_port), 0, 3)
        grid.addWidget(self._field("Destination port", self.destination_port), 0, 4)
        grid.addWidget(self._field("Min length (bytes)", self.min_length), 1, 0)
        grid.addWidget(self._field("Max length (bytes)", self.max_length), 1, 1)
        grid.setColumnStretch(5, 1)

        self._clear_button = QPushButton("Clear filters")
        self._clear_button.setObjectName("GhostButton")
        self._clear_button.clicked.connect(self._on_clear)
        clear_row = QHBoxLayout()
        clear_row.addStretch(1)
        clear_row.addWidget(self._clear_button)
        outer.addLayout(grid)
        outer.addLayout(clear_row)

        hint_row = QHBoxLayout()
        hint = QLabel(
            "All populated fields are combined with AND. IP fields match substrings. "
            "Search uses the packet search box above."
        )
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        self._validation = QLabel("")
        self._validation.setObjectName("WarningBadge")
        self._validation.hide()
        hint_row.addWidget(hint, 1)
        hint_row.addWidget(self._validation)
        outer.addLayout(hint_row)

        self.protocol.currentIndexChanged.connect(self._schedule)
        for line_edit in (self.source_ip, self.destination_ip):
            line_edit.textChanged.connect(self._schedule)
        for spin in (
            self.source_port,
            self.destination_port,
            self.min_length,
            self.max_length,
        ):
            spin.valueChanged.connect(self._schedule)
        self.set_protocol_options([])

    @staticmethod
    def _port_spin() -> QSpinBox:
        spin = QSpinBox()
        spin.setRange(0, 65535)
        spin.setSpecialValueText("Any")
        spin.setAccelerated(True)
        spin.setValue(0)
        return spin

    @staticmethod
    def _length_spin() -> QSpinBox:
        spin = QSpinBox()
        spin.setRange(0, 1_000_000)
        spin.setSpecialValueText("Any")
        spin.setSingleStep(64)
        spin.setAccelerated(True)
        return spin

    @staticmethod
    def _field(caption: str, widget: QWidget) -> QWidget:
        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)
        label = QLabel(caption)
        label.setObjectName("CardCaption")
        layout.addWidget(label)
        layout.addWidget(widget)
        return container

    def set_protocol_options(self, options: list[tuple[str, int]]) -> None:
        current = self.protocol.currentData()
        self.protocol.blockSignals(True)
        self.protocol.clear()
        self.protocol.addItem("All protocols", None)
        for protocol, count in options:
            self.protocol.addItem(f"{protocol}  ({count:,})", protocol)
        index = self.protocol.findData(current)
        self.protocol.setCurrentIndex(index if index >= 0 else 0)
        self.protocol.blockSignals(False)

    def set_criteria(self, criteria: PacketFilter) -> None:
        self._updating = True
        try:
            index = self.protocol.findData(criteria.protocol)
            self.protocol.setCurrentIndex(index if index >= 0 else 0)
            self.source_ip.setText(criteria.source_ip)
            self.destination_ip.setText(criteria.destination_ip)
            self.source_port.setValue(criteria.source_port or 0)
            self.destination_port.setValue(criteria.destination_port or 0)
            self.min_length.setValue(criteria.min_length or 0)
            self.max_length.setValue(criteria.max_length or 0)
            self._validate()
            self._clear_button.setEnabled(self._has_panel_criteria())
        finally:
            self._updating = False

    def build_criteria(self) -> PacketFilter:
        return PacketFilter(
            protocol=self.protocol.currentData(),
            source_ip=self.source_ip.text(),
            destination_ip=self.destination_ip.text(),
            source_port=self.source_port.value() or None,
            destination_port=self.destination_port.value() or None,
            min_length=self.min_length.value() or None,
            max_length=self.max_length.value() or None,
        )

    def focus_search_target(self) -> QLineEdit:
        return self.source_ip

    def _schedule(self) -> None:
        if self._updating:
            return
        self._clear_button.setEnabled(self._has_panel_criteria())
        self._timer.start()

    def _emit_criteria(self) -> None:
        if self._updating:
            return
        self._validate()
        self.criteria_changed.emit(self.build_criteria())

    def _on_clear(self) -> None:
        self._timer.stop()
        self._updating = True
        self.protocol.setCurrentIndex(0)
        self.source_ip.clear()
        self.destination_ip.clear()
        for spin in (
            self.source_port,
            self.destination_port,
            self.min_length,
            self.max_length,
        ):
            spin.setValue(0)
        self._updating = False
        self._clear_button.setEnabled(False)
        self._validation.hide()
        self.clear_requested.emit()

    def _validate(self) -> None:
        minimum = self.min_length.value()
        maximum = self.max_length.value()
        if minimum and maximum and minimum > maximum:
            self._validation.setText("Min length exceeds max")
            self._validation.show()
        else:
            self._validation.hide()

    def _has_panel_criteria(self) -> bool:
        return bool(
            self.protocol.currentData()
            or self.source_ip.text().strip()
            or self.destination_ip.text().strip()
            or self.source_port.value()
            or self.destination_port.value()
            or self.min_length.value()
            or self.max_length.value()
        )

    def set_clear_enabled(self, enabled: bool) -> None:
        self._clear_button.setEnabled(enabled)

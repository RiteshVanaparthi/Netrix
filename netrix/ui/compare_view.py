"""Capture comparison view: diff two PCAP/PCAPNG captures side-by-side."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from netrix.app.config import FILE_DIALOG_FILTER
from netrix.core.capture_compare import CaptureComparison, compare_captures
from netrix.core.formatting import format_bytes, format_count, format_duration
from netrix.core.packet_parser import read_capture
from netrix.core.packet_record import CaptureSession
from netrix.ui.widgets.common import ElidedLabel, StatCard


class CompareView(QWidget):
    """Compare the active capture against another PCAP/PCAPNG file."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._baseline: CaptureSession | None = None
        self._other: CaptureSession | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 14)
        outer.setSpacing(10)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setContentsMargins(0, 0, 0, 0)
        title_box.setSpacing(1)
        title = QLabel("Capture Comparison")
        title.setObjectName("PageTitle")
        self._subtitle = ElidedLabel("Compare the active capture against a second PCAP/PCAPNG file.")
        self._subtitle.setObjectName("Muted")
        title_box.addWidget(title)
        title_box.addWidget(self._subtitle)
        header.addLayout(title_box, 1)
        self._pick_btn = QPushButton("Select Second Capture\u2026")
        self._pick_btn.clicked.connect(self._pick_second_capture)
        header.addWidget(self._pick_btn)
        outer.addLayout(header)

        cards = QHBoxLayout()
        self._pkt_delta = StatCard("Packet Delta", "\u2014")
        self._byte_delta = StatCard("Byte Delta", "\u2014")
        self._new_hosts = StatCard("New Hosts in B", "\u2014")
        self._new_ports = StatCard("New Ports in B", "\u2014")
        for c in (self._pkt_delta, self._byte_delta, self._new_hosts, self._new_ports):
            cards.addWidget(c)
        outer.addLayout(cards)

        self._tabs = QTabWidget()
        self._proto_table = self._make_table(["Protocol", "Capture A", "Capture B", "Packet Delta", "Byte Delta"])
        self._host_table = self._make_table(["Host", "Presence", "Packets A", "Packets B", "Delta"])
        self._conv_table = self._make_table(["Protocol", "Endpoint A", "Endpoint B", "Presence", "Pkts A / B"])
        self._tabs.addTab(self._proto_table, "Protocols")
        self._tabs.addTab(self._host_table, "Hosts")
        self._tabs.addTab(self._conv_table, "Conversations")
        outer.addWidget(self._tabs, 1)

    @staticmethod
    def _make_table(headers: list[str]) -> QTableWidget:
        table = QTableWidget(0, len(headers))
        table.setHorizontalHeaderLabels(headers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        return table

    def set_baseline(self, session: CaptureSession | None) -> None:
        self._baseline = session
        if session is None:
            self._subtitle.setText("Open a capture first, then select a second capture to compare.")
            self._pick_btn.setEnabled(False)
        else:
            self._subtitle.setText(f"Baseline (A): {session.file_name} ({format_count(session.packet_count)} packets)")
            self._pick_btn.setEnabled(True)
            if self._other is not None:
                self._render(compare_captures(session, self._other))

    def _pick_second_capture(self) -> None:
        if self._baseline is None:
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Capture B for Comparison", str(self._baseline.path.parent), FILE_DIALOG_FILTER
        )
        if not path:
            return
        try:
            self._other = read_capture(Path(path), max_packets=max(50_000, self._baseline.packet_count))
        except Exception as exc:
            QMessageBox.critical(self, "Could not parse capture", str(exc))
            return
        self._subtitle.setText(
            f"A: {self._baseline.file_name} ({format_duration(self._baseline.duration)})  vs  "
            f"B: {self._other.file_name} ({format_duration(self._other.duration)})"
        )
        self._render(compare_captures(self._baseline, self._other))

    def _render(self, diff: CaptureComparison) -> None:
        sign_pkt = "+" if diff.packet_delta > 0 else ""
        sign_byt = "+" if diff.byte_delta > 0 else ""
        self._pkt_delta.set_value(f"{sign_pkt}{diff.packet_delta}")
        self._byte_delta.set_value(f"{sign_byt}{format_bytes(abs(diff.byte_delta))}" if diff.byte_delta >= 0 else f"-{format_bytes(abs(diff.byte_delta))}")
        self._new_hosts.set_value(str(sum(1 for h in diff.host_deltas if h.status == "Only in B")))
        self._new_ports.set_value(str(len(diff.ports_only_in_b)))

        self._proto_table.setRowCount(len(diff.protocol_deltas))
        for row, d in enumerate(diff.protocol_deltas):
            self._proto_table.setItem(row, 0, QTableWidgetItem(d.protocol))
            self._proto_table.setItem(row, 1, QTableWidgetItem(str(d.count_a)))
            self._proto_table.setItem(row, 2, QTableWidgetItem(str(d.count_b)))
            self._proto_table.setItem(row, 3, QTableWidgetItem(f"{d.packet_delta:+d}"))
            self._proto_table.setItem(row, 4, QTableWidgetItem(f"{d.byte_delta:+d}"))

        self._host_table.setRowCount(len(diff.host_deltas))
        for row, h in enumerate(diff.host_deltas):
            self._host_table.setItem(row, 0, QTableWidgetItem(h.host))
            self._host_table.setItem(row, 1, QTableWidgetItem(h.status))
            self._host_table.setItem(row, 2, QTableWidgetItem(str(h.packets_a)))
            self._host_table.setItem(row, 3, QTableWidgetItem(str(h.packets_b)))
            self._host_table.setItem(row, 4, QTableWidgetItem(f"{h.packet_delta:+d}"))

        self._conv_table.setRowCount(len(diff.conversation_deltas))
        for row, c in enumerate(diff.conversation_deltas):
            self._conv_table.setItem(row, 0, QTableWidgetItem(c.protocol))
            self._conv_table.setItem(row, 1, QTableWidgetItem(c.endpoint_a))
            self._conv_table.setItem(row, 2, QTableWidgetItem(c.endpoint_b))
            self._conv_table.setItem(row, 3, QTableWidgetItem(c.status))
            self._conv_table.setItem(row, 4, QTableWidgetItem(f"{c.packets_a} / {c.packets_b}"))

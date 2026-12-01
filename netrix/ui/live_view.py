"""Live network monitoring view (interface selection, BPF filter, stats, alerts, PCAP save)."""

from __future__ import annotations

import time
from collections import Counter

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from netrix.app.live_worker import LiveCaptureWorker
from netrix.core.formatting import format_bytes, format_count, format_timestamp_utc
from netrix.core.live_capture import (
    LiveAlertRule,
    LiveCaptureBuffer,
    evaluate_live_alerts,
    list_network_interfaces,
    live_capture_availability,
)
from netrix.core.packet_record import PacketRecord
from netrix.ui.widgets.common import ElidedLabel, StatCard


class LiveView(QWidget):
    """Real-time packet monitoring and capture-to-PCAP workspace."""

    open_captured_file_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._worker: LiveCaptureWorker | None = None
        self._buffer: LiveCaptureBuffer | None = None
        self._start_time: float | None = None
        self._proto_counts: Counter[str] = Counter()
        self._rules: list[LiveAlertRule] = []

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 14)
        outer.setSpacing(10)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setContentsMargins(0, 0, 0, 0)
        title_box.setSpacing(1)
        title = QLabel("Live Network Monitor")
        title.setObjectName("PageTitle")
        self._subtitle = ElidedLabel("Select a network interface to capture and monitor traffic in real time.")
        self._subtitle.setObjectName("Muted")
        title_box.addWidget(title)
        title_box.addWidget(self._subtitle)
        header.addLayout(title_box, 1)
        outer.addLayout(header)

        self._status_banner = QFrame()
        self._status_banner.setObjectName("Banner")
        banner_layout = QHBoxLayout(self._status_banner)
        banner_layout.setContentsMargins(10, 6, 10, 6)
        self._status_label = QLabel("")
        self._status_label.setObjectName("Muted")
        self._status_label.setWordWrap(True)
        banner_layout.addWidget(self._status_label, 1)
        outer.addWidget(self._status_banner)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        controls.addWidget(QLabel("Interface:"))
        self._iface_combo = QComboBox()
        self._iface_combo.setMinimumWidth(220)
        controls.addWidget(self._iface_combo, 1)

        self._bpf_edit = QLineEdit()
        self._bpf_edit.setPlaceholderText("Optional BPF capture filter (e.g. tcp port 443)")
        controls.addWidget(self._bpf_edit, 1)

        self._start_btn = QPushButton("Start Capture")
        self._start_btn.clicked.connect(self._start_capture)
        self._stop_btn = QPushButton("Stop")
        self._stop_btn.setObjectName("SecondaryButton")
        self._stop_btn.setEnabled(False)
        self._stop_btn.clicked.connect(self._stop_capture)
        self._save_btn = QPushButton("Save PCAP\u2026")
        self._save_btn.setObjectName("GhostButton")
        self._save_btn.setEnabled(False)
        self._save_btn.clicked.connect(self._save_pcap)
        controls.addWidget(self._start_btn)
        controls.addWidget(self._stop_btn)
        controls.addWidget(self._save_btn)
        outer.addLayout(controls)

        # Alert rule bar
        alert_bar = QHBoxLayout()
        alert_bar.setSpacing(8)
        alert_bar.addWidget(QLabel("Alert threshold (pkt/s):"))
        self._alert_pps = QSpinBox()
        self._alert_pps.setRange(0, 100_000)
        self._alert_pps.setSpecialValueText("Off")
        alert_bar.addWidget(self._alert_pps)
        alert_bar.addWidget(QLabel("Alert protocol:"))
        self._alert_proto = QComboBox()
        self._alert_proto.addItems(["Any", "TCP", "UDP", "DNS", "HTTP", "ICMP", "ARP"])
        alert_bar.addWidget(self._alert_proto)
        alert_bar.addWidget(QLabel("Retain in RAM:"))
        self._retain_spin = QSpinBox()
        self._retain_spin.setRange(500, 50_000)
        self._retain_spin.setSingleStep(500)
        self._retain_spin.setValue(5_000)
        self._retain_spin.setSuffix(" pkts")
        self._retain_spin.setToolTip(
            "Maximum packets kept in memory for live preview; all packets are spooled to a temp PCAP file."
        )
        alert_bar.addWidget(self._retain_spin)
        alert_bar.addWidget(QLabel("Max capture:"))
        self._max_capture_spin = QSpinBox()
        self._max_capture_spin.setRange(0, 1_000_000)
        self._max_capture_spin.setSingleStep(10_000)
        self._max_capture_spin.setValue(50_000)
        self._max_capture_spin.setSpecialValueText("Unlimited")
        self._max_capture_spin.setSuffix(" pkts")
        self._max_capture_spin.setToolTip(
            "Stop capture automatically after this many packets (0 = unlimited)."
        )
        alert_bar.addWidget(self._max_capture_spin)
        self._alert_banner = QLabel("No live alerts triggered.")
        self._alert_banner.setObjectName("Muted")
        alert_bar.addWidget(self._alert_banner, 1)
        outer.addLayout(alert_bar)

        cards = QHBoxLayout()
        self._pkt_card = StatCard("Captured Packets", "0")
        self._byte_card = StatCard("Captured Bytes", "0 B")
        self._rate_card = StatCard("Rate", "0.0 pkt/s")
        self._proto_card = StatCard("Top Protocol", "\u2014")
        for c in (self._pkt_card, self._byte_card, self._rate_card, self._proto_card):
            cards.addWidget(c)
        outer.addLayout(cards)

        self._table = QTableWidget(0, 6)
        self._table.setHorizontalHeaderLabels(["#", "Time (UTC)", "Source", "Destination", "Protocol", "Info"])
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        outer.addWidget(self._table, 1)

        self.refresh_interfaces()

    def refresh_interfaces(self) -> None:
        available, reason = live_capture_availability()
        self._status_label.setText(reason)
        self._iface_combo.clear()
        ifaces = list_network_interfaces()
        for iface in ifaces:
            self._iface_combo.addItem(iface.display_label, iface.name)
        self._start_btn.setEnabled(available and bool(ifaces))

    def _start_capture(self) -> None:
        if self._worker is not None:
            return
        iface = self._iface_combo.currentData()
        if not iface:
            return
        if self._buffer is not None:
            self._buffer.close()
        self._buffer = LiveCaptureBuffer(max_retained=self._retain_spin.value())
        self._proto_counts.clear()
        self._table.setRowCount(0)
        self._start_time = time.monotonic()
        self._rules = []
        if self._alert_pps.value() > 0:
            proto = self._alert_proto.currentText()
            self._rules.append(
                LiveAlertRule(
                    name=f"Traffic >= {self._alert_pps.value()} pkt/s",
                    protocol=None if proto == "Any" else proto,
                    min_packets_per_sec=float(self._alert_pps.value()),
                )
            )
        max_pkts = self._max_capture_spin.value()
        self._worker = LiveCaptureWorker(
            iface,
            bpf_filter=self._bpf_edit.text(),
            max_packets=max_pkts if max_pkts > 0 else None,
            parent=self,
        )
        self._worker.packets_captured.connect(self._on_packets)
        self._worker.capture_error.connect(self._on_error)
        self._worker.limit_reached.connect(self._on_limit_reached)
        self._worker.capture_stopped.connect(self._on_stopped)
        self._start_btn.setEnabled(False)
        self._stop_btn.setEnabled(True)
        self._save_btn.setEnabled(False)
        self._worker.start()

    def _stop_capture(self) -> None:
        if self._worker is not None:
            self._worker.stop()
            self._stop_btn.setEnabled(False)

    def _on_packets(self, batch: list[PacketRecord]) -> None:
        if self._buffer is None:
            return
        self._buffer.append_batch(batch)
        for rec in batch:
            self._proto_counts[rec.protocol] += 1
            if self._table.rowCount() >= 500:
                self._table.removeRow(0)
            row = self._table.rowCount()
            self._table.insertRow(row)
            self._table.setItem(row, 0, QTableWidgetItem(str(rec.number)))
            self._table.setItem(row, 1, QTableWidgetItem(format_timestamp_utc(rec.timestamp)))
            self._table.setItem(row, 2, QTableWidgetItem(rec.display_source))
            self._table.setItem(row, 3, QTableWidgetItem(rec.display_destination))
            self._table.setItem(row, 4, QTableWidgetItem(rec.protocol))
            self._table.setItem(row, 5, QTableWidgetItem(rec.info))

        elapsed = max(0.25, time.monotonic() - (self._start_time or time.monotonic()))
        self._pkt_card.set_value(format_count(self._buffer.total_packets))
        self._byte_card.set_value(format_bytes(self._buffer.total_bytes))
        self._rate_card.set_value(f"{self._buffer.total_packets / elapsed:.1f} pkt/s")
        if self._proto_counts:
            top_p, top_c = self._proto_counts.most_common(1)[0]
            self._proto_card.set_value(f"{top_p} ({top_c})")

        alerts = evaluate_live_alerts(
            batch, window_seconds=0.25, rules=self._rules, now_ts=time.time()
        )
        if alerts:
            self._alert_banner.setText(alerts[0].message)

    def _on_error(self, message: str) -> None:
        self._status_label.setText(message)
        QMessageBox.warning(self, "Live Capture", message)

    def _on_limit_reached(self, limit: int) -> None:
        msg = f"Capture stopped automatically: reached {limit:,} packet limit."
        self._status_label.setText(msg)
        self._alert_banner.setText(msg)

    def _on_stopped(self) -> None:
        if self._worker is not None:
            self._worker.deleteLater()
            self._worker = None
        self._stop_btn.setEnabled(False)
        available, _ = live_capture_availability()
        self._start_btn.setEnabled(available and self._iface_combo.count() > 0)
        self._save_btn.setEnabled(bool(self._buffer and self._buffer.total_packets > 0))

    def _save_pcap(self) -> None:
        if self._buffer is None or self._buffer.total_packets == 0:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Live Capture as PCAP", "live-capture.pcap", "PCAP files (*.pcap)"
        )
        if not path:
            return
        try:
            self._buffer.save_to(path)
            self.open_captured_file_requested.emit(path)
        except Exception as exc:
            QMessageBox.critical(self, "Save PCAP failed", str(exc))

    def shutdown(self) -> None:
        if self._worker is not None:
            self._worker.stop()
            self._worker.wait(3_000)
            self._worker = None
        if self._buffer is not None:
            self._buffer.close()
            self._buffer = None

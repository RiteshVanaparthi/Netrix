"""Diagnostics workspace: Anomaly Report, DNS Intelligence, TCP Analyzer, Protocol Insights, Timeline."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from netrix.core.anomaly_detector import AnomalyFinding, AnomalyReport, detect_anomalies
from netrix.core.dns_correlation import DnsIntelligenceReport, correlate_dns
from netrix.core.formatting import format_count, format_timestamp_utc
from netrix.core.packet_record import PacketRecord
from netrix.core.protocol_insights import ProtocolInsights, analyze_protocol_insights
from netrix.core.tcp_diagnostics import TcpDiagnosticsReport, analyze_tcp_performance
from netrix.core.timeline import PacketTimeline, build_packet_timeline
from netrix.ui.widgets.common import ElidedLabel, StatCard


class DiagnosticsView(QWidget):
    """Unified diagnostics, correlation, timeline, and anomaly investigation view."""

    jump_to_packet_requested = Signal(int)
    filter_packets_requested = Signal(object)  # frozenset[int], label

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._capture_name = "Capture"
        self._anomaly_report = AnomalyReport(total_packets_analyzed=0)
        self._dns_report = DnsIntelligenceReport()
        self._tcp_report = TcpDiagnosticsReport()
        self._insights = ProtocolInsights()
        self._timeline = PacketTimeline()

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 14)
        outer.setSpacing(10)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setContentsMargins(0, 0, 0, 0)
        title_box.setSpacing(1)
        title = QLabel("Diagnostics & Intelligence")
        title.setObjectName("PageTitle")
        self._subtitle = ElidedLabel(
            "Explainable anomaly detection, DNS correlation, TCP health, protocol insights, and timeline."
        )
        self._subtitle.setObjectName("Muted")
        title_box.addWidget(title)
        title_box.addWidget(self._subtitle)
        header.addLayout(title_box, 1)
        outer.addLayout(header)

        self._tabs = QTabWidget()
        self._build_anomaly_tab()
        self._build_dns_tab()
        self._build_tcp_tab()
        self._build_protocols_tab()
        self._build_timeline_tab()
        outer.addWidget(self._tabs, 1)

    # ------------------------------------------------------------------
    # Tab 1: Explainable Anomaly Report
    # ------------------------------------------------------------------
    def _build_anomaly_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(8)

        cards = QHBoxLayout()
        self._anom_total = StatCard("Indicators", "0")
        self._anom_high = StatCard("High", "0")
        self._anom_med = StatCard("Medium", "0")
        self._anom_low = StatCard("Low", "0")
        for c in (self._anom_total, self._anom_high, self._anom_med, self._anom_low):
            cards.addWidget(c)
        layout.addLayout(cards)

        toolbar = QHBoxLayout()
        note = QLabel(
            "Findings are statistical and rule-based indicators backed by packet evidence, not confirmed attacks."
        )
        note.setObjectName("Muted")
        note.setWordWrap(True)
        toolbar.addWidget(note, 1)
        self._filter_finding_btn = QPushButton("Filter Packets to Finding")
        self._filter_finding_btn.setObjectName("SecondaryButton")
        self._filter_finding_btn.setEnabled(False)
        self._filter_finding_btn.clicked.connect(self._filter_to_selected_finding)
        export_md_btn = QPushButton("Export Report (MD)")
        export_md_btn.setObjectName("GhostButton")
        export_md_btn.clicked.connect(self._export_anomaly_markdown)
        export_json_btn = QPushButton("Export Report (JSON)")
        export_json_btn.setObjectName("GhostButton")
        export_json_btn.clicked.connect(self._export_anomaly_json)
        toolbar.addWidget(self._filter_finding_btn)
        toolbar.addWidget(export_md_btn)
        toolbar.addWidget(export_json_btn)
        layout.addLayout(toolbar)

        splitter = QSplitter(Qt.Orientation.Vertical)
        self._anom_table = QTableWidget(0, 4)
        self._anom_table.setHorizontalHeaderLabels(["Severity", "Category", "Indicator", "Observation"])
        self._anom_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._anom_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._anom_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._anom_table.verticalHeader().setVisible(False)
        self._anom_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._anom_table.currentCellChanged.connect(self._on_anomaly_selected)
        splitter.addWidget(self._anom_table)

        self._anom_detail = QPlainTextEdit()
        self._anom_detail.setReadOnly(True)
        splitter.addWidget(self._anom_detail)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 2)
        layout.addWidget(splitter, 1)
        self._tabs.addTab(tab, "Anomaly Report")

    # ------------------------------------------------------------------
    # Tab 2: DNS Correlation & Intelligence
    # ------------------------------------------------------------------
    def _build_dns_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(8)

        cards = QHBoxLayout()
        self._dns_queries = StatCard("Queries", "0")
        self._dns_matched = StatCard("Matched", "0")
        self._dns_failed = StatCard("Failed", "0")
        self._dns_unanswered = StatCard("Unanswered", "0")
        self._dns_rtt = StatCard("Avg RTT", "\u2014")
        for c in (
            self._dns_queries,
            self._dns_matched,
            self._dns_failed,
            self._dns_unanswered,
            self._dns_rtt,
        ):
            cards.addWidget(c)
        layout.addLayout(cards)

        self._dns_table = QTableWidget(0, 8)
        self._dns_table.setHorizontalHeaderLabels(
            ["Query #", "Resp #", "Domain", "Type", "Status", "RTT (ms)", "Client", "Answers"]
        )
        self._dns_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._dns_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._dns_table.verticalHeader().setVisible(False)
        self._dns_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self._dns_table.horizontalHeader().setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        self._dns_table.cellDoubleClicked.connect(self._on_dns_double_click)
        layout.addWidget(self._dns_table, 1)
        self._tabs.addTab(tab, "DNS Intelligence")

    # ------------------------------------------------------------------
    # Tab 3: TCP Performance Analyzer
    # ------------------------------------------------------------------
    def _build_tcp_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(8)

        cards = QHBoxLayout()
        self._tcp_streams = StatCard("Streams", "0")
        self._tcp_retrans = StatCard("Retransmissions", "0")
        self._tcp_dupack = StatCard("Dup ACKs", "0")
        self._tcp_ooo = StatCard("Out-of-Order", "0")
        self._tcp_rst = StatCard("Resets (RST)", "0")
        self._tcp_slow = StatCard("Slow Handshakes", "0")
        for c in (
            self._tcp_streams,
            self._tcp_retrans,
            self._tcp_dupack,
            self._tcp_ooo,
            self._tcp_rst,
            self._tcp_slow,
        ):
            cards.addWidget(c)
        layout.addLayout(cards)

        self._tcp_table = QTableWidget(0, 5)
        self._tcp_table.setHorizontalHeaderLabels(["Packet #", "Time (UTC)", "Issue", "Stream", "Detail"])
        self._tcp_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._tcp_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tcp_table.verticalHeader().setVisible(False)
        self._tcp_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._tcp_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._tcp_table.cellDoubleClicked.connect(self._on_tcp_double_click)
        layout.addWidget(self._tcp_table, 1)
        self._tabs.addTab(tab, "TCP Analyzer")

    # ------------------------------------------------------------------
    # Tab 4: Protocol Insights (ARP / DHCP / VLAN / IPv6 / HTTP / TLS)
    # ------------------------------------------------------------------
    def _build_protocols_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(8)

        cards = QHBoxLayout()
        self._proto_vlan = StatCard("VLANs", "0")
        self._proto_ipv6 = StatCard("IPv6 Packets", "0")
        self._proto_arp = StatCard("ARP", "0")
        self._proto_dhcp = StatCard("DHCP", "0")
        self._proto_http = StatCard("HTTP", "0")
        self._proto_tls = StatCard("TLS Handshakes", "0")
        for c in (
            self._proto_vlan,
            self._proto_ipv6,
            self._proto_arp,
            self._proto_dhcp,
            self._proto_http,
            self._proto_tls,
        ):
            cards.addWidget(c)
        layout.addLayout(cards)

        self._proto_table = QTableWidget(0, 5)
        self._proto_table.setHorizontalHeaderLabels(["Packet #", "Protocol", "Source", "Destination", "Metadata"])
        self._proto_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._proto_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._proto_table.verticalHeader().setVisible(False)
        self._proto_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self._proto_table.cellDoubleClicked.connect(self._on_proto_double_click)
        layout.addWidget(self._proto_table, 1)
        self._tabs.addTab(tab, "Protocol Insights")

    # ------------------------------------------------------------------
    # Tab 5: Packet Timeline
    # ------------------------------------------------------------------
    def _build_timeline_tab(self) -> None:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(8)

        hint = QLabel("Double-click any time bucket or notable event to jump to that packet in the Packets view.")
        hint.setObjectName("Muted")
        layout.addWidget(hint)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self._tl_buckets = QTableWidget(0, 5)
        self._tl_buckets.setHorizontalHeaderLabels(["Window", "Start #", "End #", "Packets", "Dominant"])
        self._tl_buckets.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._tl_buckets.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tl_buckets.verticalHeader().setVisible(False)
        self._tl_buckets.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self._tl_buckets.cellDoubleClicked.connect(self._on_bucket_double_click)
        splitter.addWidget(self._tl_buckets)

        self._tl_events = QTableWidget(0, 4)
        self._tl_events.setHorizontalHeaderLabels(["Packet #", "Time (UTC)", "Event", "Summary"])
        self._tl_events.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._tl_events.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._tl_events.verticalHeader().setVisible(False)
        self._tl_events.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self._tl_events.cellDoubleClicked.connect(self._on_event_double_click)
        splitter.addWidget(self._tl_events)
        layout.addWidget(splitter, 1)
        self._tabs.addTab(tab, "Packet Timeline")

    # ------------------------------------------------------------------
    # Population
    # ------------------------------------------------------------------
    def set_records(
        self,
        records: list[PacketRecord],
        *,
        capture_name: str = "Capture",
        bookmarked_numbers: set[int] | None = None,
    ) -> None:
        self._capture_name = capture_name
        self._anomaly_report = detect_anomalies(records)
        self._dns_report = correlate_dns(records)
        self._tcp_report = analyze_tcp_performance(records)
        self._insights = analyze_protocol_insights(records)
        self._timeline = build_packet_timeline(records, bookmarked_numbers=bookmarked_numbers)

        self._populate_anomalies()
        self._populate_dns()
        self._populate_tcp()
        self._populate_protocols()
        self._populate_timeline()

    def _populate_anomalies(self) -> None:
        r = self._anomaly_report
        self._anom_total.set_value(str(len(r.findings)))
        self._anom_high.set_value(str(r.high_count))
        self._anom_med.set_value(str(r.medium_count))
        self._anom_low.set_value(str(r.low_count))

        severity_colors = {
            "High": QColor("#f87171"),
            "Medium": QColor("#fbbf24"),
            "Low": QColor("#2dd4bf"),
        }
        self._anom_table.setRowCount(len(r.findings))
        for row, f in enumerate(r.findings):
            sev_item = QTableWidgetItem(f.severity)
            if f.severity in severity_colors:
                sev_item.setForeground(severity_colors[f.severity])
            self._anom_table.setItem(row, 0, sev_item)
            self._anom_table.setItem(row, 1, QTableWidgetItem(f.category))
            self._anom_table.setItem(row, 2, QTableWidgetItem(f.title))
            self._anom_table.setItem(row, 3, QTableWidgetItem(f.observation))

        if r.findings:
            self._anom_table.selectRow(0)
            self._anom_detail.setPlainText(r.findings[0].to_markdown())
            self._filter_finding_btn.setEnabled(bool(r.findings[0].packet_numbers))
        else:
            self._anom_detail.setPlainText(r.to_markdown(self._capture_name))
            self._filter_finding_btn.setEnabled(False)

    def _on_anomaly_selected(self, row: int, *_args) -> None:
        if 0 <= row < len(self._anomaly_report.findings):
            f: AnomalyFinding = self._anomaly_report.findings[row]
            self._anom_detail.setPlainText(f.to_markdown())
            self._filter_finding_btn.setEnabled(bool(f.packet_numbers))

    def _filter_to_selected_finding(self) -> None:
        row = self._anom_table.currentRow()
        if 0 <= row < len(self._anomaly_report.findings):
            f = self._anomaly_report.findings[row]
            if f.packet_numbers:
                self.filter_packets_requested.emit(
                    (frozenset(f.packet_numbers), f"{f.category} indicator")
                )

    def _export_anomaly_markdown(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Investigation Report (Markdown)", "netrix-investigation.md", "Markdown (*.md)"
        )
        if not path:
            return
        try:
            Path(path).write_text(self._anomaly_report.to_markdown(self._capture_name), encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))

    def _export_anomaly_json(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Investigation Report (JSON)", "netrix-investigation.json", "JSON (*.json)"
        )
        if not path:
            return
        try:
            Path(path).write_text(
                json.dumps(self._anomaly_report.to_dict(), indent=2), encoding="utf-8"
            )
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))

    def _populate_dns(self) -> None:
        r = self._dns_report
        self._dns_queries.set_value(format_count(r.total_queries))
        self._dns_matched.set_value(format_count(r.matched_count))
        self._dns_failed.set_value(format_count(r.failed_count))
        self._dns_unanswered.set_value(format_count(r.unanswered_count))
        self._dns_rtt.set_value(f"{r.avg_rtt_ms:.2f} ms" if r.avg_rtt_ms is not None else "\u2014")

        self._dns_table.setRowCount(len(r.exchanges))
        for row, ex in enumerate(r.exchanges):
            self._dns_table.setItem(row, 0, QTableWidgetItem(str(ex.query_packet or "\u2014")))
            self._dns_table.setItem(row, 1, QTableWidgetItem(str(ex.response_packet or "\u2014")))
            self._dns_table.setItem(row, 2, QTableWidgetItem(ex.query_name))
            self._dns_table.setItem(row, 3, QTableWidgetItem(ex.qtype_name))
            status_item = QTableWidgetItem(ex.status)
            if ex.is_failed:
                status_item.setForeground(QColor("#f87171"))
            elif ex.is_unanswered:
                status_item.setForeground(QColor("#fbbf24"))
            elif ex.status == "Resolved":
                status_item.setForeground(QColor("#34d399"))
            self._dns_table.setItem(row, 4, status_item)
            self._dns_table.setItem(row, 5, QTableWidgetItem(f"{ex.rtt_ms:.2f}" if ex.rtt_ms is not None else "\u2014"))
            self._dns_table.setItem(row, 6, QTableWidgetItem(ex.client_ip))
            self._dns_table.setItem(row, 7, QTableWidgetItem(", ".join(ex.answers) or "\u2014"))

    def _populate_tcp(self) -> None:
        r = self._tcp_report
        self._tcp_streams.set_value(format_count(r.stream_count))
        self._tcp_retrans.set_value(format_count(r.retransmissions))
        self._tcp_dupack.set_value(format_count(r.duplicate_acks))
        self._tcp_ooo.set_value(format_count(r.out_of_order))
        self._tcp_rst.set_value(format_count(r.resets))
        self._tcp_slow.set_value(format_count(r.unusual_handshakes))

        self._tcp_table.setRowCount(len(r.issues))
        for row, issue in enumerate(r.issues):
            self._tcp_table.setItem(row, 0, QTableWidgetItem(str(issue.packet_number)))
            self._tcp_table.setItem(row, 1, QTableWidgetItem(format_timestamp_utc(issue.timestamp)))
            self._tcp_table.setItem(row, 2, QTableWidgetItem(issue.issue_type))
            self._tcp_table.setItem(row, 3, QTableWidgetItem(issue.stream_label))
            self._tcp_table.setItem(row, 4, QTableWidgetItem(issue.detail))

    def _populate_protocols(self) -> None:
        ins = self._insights
        self._proto_vlan.set_value(format_count(len(ins.vlan_counts)))
        self._proto_ipv6.set_value(format_count(ins.ipv6_packets))
        self._proto_arp.set_value(format_count(len(ins.arp_entries)))
        self._proto_dhcp.set_value(format_count(len(ins.dhcp_events)))
        self._proto_http.set_value(format_count(len(ins.http_transactions)))
        self._proto_tls.set_value(format_count(len(ins.tls_handshakes)))

        rows: list[tuple[int, str, str, str, str]] = []
        for arp in ins.arp_entries:
            rows.append((arp.packet_number, "ARP", arp.sender_ip, arp.target_ip, f"{arp.operation} ({arp.sender_mac})"))
        for dhcp in ins.dhcp_events:
            rows.append((dhcp.packet_number, "DHCP", dhcp.client_mac, "\u2014", f"{dhcp.message_type} hostname={dhcp.hostname}"))
        for http in ins.http_transactions:
            status_str = f" [{http.status}]" if http.status is not None else ""
            rows.append((http.packet_number, "HTTP", http.source, http.destination, f"{http.method} {http.host}{http.uri}{status_str}"))
        for tls in ins.tls_handshakes:
            sni_str = f" SNI={tls.sni}" if tls.sni else ""
            rows.append((tls.packet_number, "TLS", tls.source, tls.destination, f"{tls.record_version} {tls.handshake_type}{sni_str}"))
        rows.sort(key=lambda item: item[0])

        self._proto_table.setRowCount(len(rows))
        for row_idx, (pkt_num, proto, src, dst, meta) in enumerate(rows):
            self._proto_table.setItem(row_idx, 0, QTableWidgetItem(str(pkt_num)))
            self._proto_table.setItem(row_idx, 1, QTableWidgetItem(proto))
            self._proto_table.setItem(row_idx, 2, QTableWidgetItem(src))
            self._proto_table.setItem(row_idx, 3, QTableWidgetItem(dst))
            self._proto_table.setItem(row_idx, 4, QTableWidgetItem(meta))

    def _populate_timeline(self) -> None:
        tl = self._timeline
        self._tl_buckets.setRowCount(len(tl.buckets))
        for row, b in enumerate(tl.buckets):
            win = format_timestamp_utc(b.start_time) if b.start_time is not None else f"Bucket {b.index + 1}"
            self._tl_buckets.setItem(row, 0, QTableWidgetItem(win))
            self._tl_buckets.setItem(row, 1, QTableWidgetItem(str(b.first_packet_number)))
            self._tl_buckets.setItem(row, 2, QTableWidgetItem(str(b.last_packet_number)))
            self._tl_buckets.setItem(row, 3, QTableWidgetItem(str(b.packet_count)))
            self._tl_buckets.setItem(row, 4, QTableWidgetItem(b.dominant_protocol))

        self._tl_events.setRowCount(len(tl.events))
        for row, ev in enumerate(tl.events):
            self._tl_events.setItem(row, 0, QTableWidgetItem(str(ev.packet_number)))
            self._tl_events.setItem(row, 1, QTableWidgetItem(ev.time_label))
            self._tl_events.setItem(row, 2, QTableWidgetItem(ev.category))
            self._tl_events.setItem(row, 3, QTableWidgetItem(ev.summary))

    def _on_dns_double_click(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._dns_report.exchanges):
            ex = self._dns_report.exchanges[row]
            pkt = ex.query_packet or ex.response_packet
            if pkt is not None:
                self.jump_to_packet_requested.emit(pkt)

    def _on_tcp_double_click(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._tcp_report.issues):
            self.jump_to_packet_requested.emit(self._tcp_report.issues[row].packet_number)

    def _on_proto_double_click(self, row: int, _col: int) -> None:
        item = self._proto_table.item(row, 0)
        if item and item.text().isdigit():
            self.jump_to_packet_requested.emit(int(item.text()))

    def _on_bucket_double_click(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._timeline.buckets):
            self.jump_to_packet_requested.emit(self._timeline.buckets[row].first_packet_number)

    def _on_event_double_click(self, row: int, _col: int) -> None:
        if 0 <= row < len(self._timeline.events):
            self.jump_to_packet_requested.emit(self._timeline.events[row].packet_number)

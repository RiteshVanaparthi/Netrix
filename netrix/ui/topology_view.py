"""Network topology visualization and per-device traffic statistics."""

from __future__ import annotations

import math

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from netrix.core.formatting import format_bytes, format_count
from netrix.core.packet_record import PacketRecord
from netrix.core.topology import NetworkTopology, TopologyNode, build_network_topology
from netrix.ui.theme import chart_palette
from netrix.ui.widgets.common import ElidedLabel, StatCard


class TopologyView(QWidget):
    """Visual map of communicating devices, IPs, ports, and connections."""

    filter_host_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._theme = "dark"
        self._topology = NetworkTopology()

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 14)
        outer.setSpacing(10)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setContentsMargins(0, 0, 0, 0)
        title_box.setSpacing(1)
        title = QLabel("Network Topology")
        title.setObjectName("PageTitle")
        self._subtitle = ElidedLabel("Visual map of communicating devices and connections.")
        self._subtitle.setObjectName("Muted")
        title_box.addWidget(title)
        title_box.addWidget(self._subtitle)
        header.addLayout(title_box, 1)
        outer.addLayout(header)

        cards = QHBoxLayout()
        cards.setSpacing(8)
        self._devices_card = StatCard("Devices", "\u2014")
        self._links_card = StatCard("Connections", "\u2014")
        self._private_card = StatCard("Private IPs", "\u2014")
        self._public_card = StatCard("Public IPs", "\u2014")
        for card in (self._devices_card, self._links_card, self._private_card, self._public_card):
            cards.addWidget(card)
        outer.addLayout(cards)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        # Left: Matplotlib topology map
        graph_card = QFrame()
        graph_card.setObjectName("ChartCard")
        graph_layout = QVBoxLayout(graph_card)
        graph_layout.setContentsMargins(10, 10, 10, 10)
        self._figure = Figure(figsize=(6, 4.5), dpi=100)
        self._canvas = FigureCanvasQTAgg(self._figure)
        graph_layout.addWidget(self._canvas, 1)
        splitter.addWidget(graph_card)

        # Right: Device table + selected device details
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(8)

        self._table = QTableWidget(0, 5)
        self._table.setHorizontalHeaderLabels(["Device", "Scope", "Packets", "Bytes", "Protocols"])
        self._table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self._table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._table.verticalHeader().setVisible(False)
        self._table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self._table.currentCellChanged.connect(self._on_device_selected)
        right_layout.addWidget(self._table, 1)

        detail_card = QFrame()
        detail_card.setObjectName("Banner")
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(12, 10, 12, 10)
        detail_layout.setSpacing(6)
        self._detail_title = QLabel("Select a device to inspect its traffic statistics")
        self._detail_title.setObjectName("CardTitle")
        self._detail_body = QLabel("")
        self._detail_body.setObjectName("Muted")
        self._detail_body.setWordWrap(True)
        self._filter_btn = QPushButton("Filter Packets to Device")
        self._filter_btn.setObjectName("SecondaryButton")
        self._filter_btn.setEnabled(False)
        self._filter_btn.clicked.connect(self._emit_filter_selected)
        detail_layout.addWidget(self._detail_title)
        detail_layout.addWidget(self._detail_body)
        detail_layout.addWidget(self._filter_btn, 0, Qt.AlignmentFlag.AlignLeft)
        right_layout.addWidget(detail_card)

        splitter.addWidget(right_panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        outer.addWidget(splitter, 1)

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        self._draw_graph()

    def set_records(self, records: list[PacketRecord]) -> None:
        self._topology = build_network_topology(records)
        nodes = self._topology.nodes
        edges = self._topology.edges
        self._devices_card.set_value(format_count(len(nodes)))
        self._links_card.set_value(format_count(len(edges)))
        self._private_card.set_value(
            format_count(sum(1 for n in nodes if n.kind == "private"))
        )
        self._public_card.set_value(
            format_count(sum(1 for n in nodes if n.kind == "public"))
        )

        self._table.setRowCount(len(nodes))
        for row, node in enumerate(nodes):
            self._table.setItem(row, 0, QTableWidgetItem(node.address))
            self._table.setItem(row, 1, QTableWidgetItem(node.kind))
            self._table.setItem(row, 2, QTableWidgetItem(format_count(node.total_packets)))
            self._table.setItem(row, 3, QTableWidgetItem(format_bytes(node.total_bytes)))
            self._table.setItem(row, 4, QTableWidgetItem(", ".join(sorted(node.protocols)[:4])))

        if nodes:
            self._table.selectRow(0)
            self._show_node_details(nodes[0])
        else:
            self._detail_title.setText("No devices to display")
            self._detail_body.setText("Open a capture to visualize network topology.")
            self._filter_btn.setEnabled(False)
        self._draw_graph()

    def _on_device_selected(self, row: int, *_args) -> None:
        if 0 <= row < len(self._topology.nodes):
            node = self._topology.nodes[row]
            self._show_node_details(node)
            self._draw_graph(highlight=node.address)

    def _show_node_details(self, node: TopologyNode) -> None:
        self._detail_title.setText(f"{node.address} ({node.kind})")
        ports_str = ", ".join(str(p) for p in sorted(node.ports)[:12]) or "None"
        peers_str = ", ".join(sorted(node.peers)[:6]) or "None"
        self._detail_body.setText(
            f"Sent: {format_count(node.packets_sent)} pkts ({format_bytes(node.bytes_sent)})  |  "
            f"Received: {format_count(node.packets_received)} pkts ({format_bytes(node.bytes_received)})\n"
            f"Protocols: {', '.join(sorted(node.protocols)) or 'None'}\n"
            f"Ports: {ports_str}\n"
            f"Peers ({len(node.peers)}): {peers_str}"
        )
        self._filter_btn.setEnabled(True)

    def _emit_filter_selected(self) -> None:
        row = self._table.currentRow()
        if 0 <= row < len(self._topology.nodes):
            self.filter_host_requested.emit(self._topology.nodes[row].address)

    def _draw_graph(self, highlight: str | None = None) -> None:
        self._figure.clear()
        palette = chart_palette(self._theme)
        self._figure.patch.set_facecolor(palette["figure"])
        ax = self._figure.add_subplot(111)
        ax.set_facecolor(palette["axes"])
        ax.axis("off")

        nodes = self._topology.nodes[:24]
        if not nodes:
            ax.text(
                0.5,
                0.5,
                "No topology data",
                ha="center",
                va="center",
                color=palette["muted"],
                transform=ax.transAxes,
            )
            self._canvas.draw_idle()
            return

        shown = {n.address for n in nodes}
        n = len(nodes)
        pos: dict[str, tuple[float, float]] = {}
        for i, node in enumerate(nodes):
            angle = (2 * math.pi * i) / max(1, n)
            pos[node.address] = (math.cos(angle), math.sin(angle))

        for edge in self._topology.edges:
            if edge.source in shown and edge.destination in shown:
                x1, y1 = pos[edge.source]
                x2, y2 = pos[edge.destination]
                is_hl = highlight in (edge.source, edge.destination)
                ax.plot(
                    [x1, x2],
                    [y1, y2],
                    color=palette["accent"] if is_hl else palette["grid"],
                    linewidth=1.8 if is_hl else 0.9,
                    alpha=0.9 if is_hl else 0.55,
                    zorder=1,
                )

        max_bytes = max((node.total_bytes for node in nodes), default=1) or 1
        for node in nodes:
            x, y = pos[node.address]
            size = 120 + 480 * (node.total_bytes / max_bytes)
            color = palette["accent"] if node.address == highlight else palette["blue"]
            ax.scatter([x], [y], s=size, color=color, edgecolors=palette["border"], linewidths=1.5, zorder=2)
            ax.text(
                x * 1.15,
                y * 1.15,
                node.address,
                fontsize=7.5,
                ha="center",
                va="center",
                color=palette["text"],
                zorder=3,
            )

        ax.set_xlim(-1.45, 1.45)
        ax.set_ylim(-1.35, 1.35)
        self._figure.subplots_adjust(left=0.04, right=0.96, top=0.96, bottom=0.04)
        self._canvas.draw_idle()

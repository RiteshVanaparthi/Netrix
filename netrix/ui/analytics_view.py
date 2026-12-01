"""Analytics dashboard built entirely from the active capture."""

from __future__ import annotations

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from netrix.core.analytics import Analytics
from netrix.core.formatting import format_bytes, format_count
from netrix.core.packet_record import CaptureSession
from netrix.ui.widgets.charts import ChartPanel
from netrix.ui.widgets.common import ElidedLabel, StatCard


class AnalyticsView(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._analytics: Analytics | None = None
        self._total_packets = 0
        self._theme = "dark"
        self._dirty = False
        self._filters: list[str] = []
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(160)
        self._refresh_timer.timeout.connect(self._refresh_now)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)
        content = QWidget()
        content.setObjectName("PageRoot")
        scroll.setWidget(content)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(10)

        heading = QVBoxLayout()
        heading.setSpacing(2)
        title = QLabel("Analytics")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Protocol mix, busiest hosts, packet sizes and traffic over time. "
            "Charts use the packet set currently selected by search and filters."
        )
        subtitle.setObjectName("PageSubtitle")
        subtitle.setWordWrap(True)
        heading.addWidget(title)
        heading.addWidget(subtitle)
        layout.addLayout(heading)

        self._filter_banner = QFrame()
        self._filter_banner.setObjectName("Banner")
        banner_layout = QHBoxLayout(self._filter_banner)
        banner_layout.setContentsMargins(10, 6, 10, 6)
        badge = QLabel("FILTERED VIEW")
        badge.setObjectName("Badge")
        self._filter_text = ElidedLabel("")
        self._filter_text.setObjectName("Muted")
        banner_layout.addWidget(badge)
        banner_layout.addWidget(self._filter_text, 1)
        self._filter_banner.hide()
        layout.addWidget(self._filter_banner)

        cards = QHBoxLayout()
        cards.setSpacing(8)
        self._packets_card = StatCard("Packets analyzed", "\u2014")
        self._average_card = StatCard("Average size", "\u2014")
        self._hosts_card = StatCard("Unique hosts", "\u2014")
        self._bytes_card = StatCard("Bytes analyzed", "\u2014")
        for card in (
            self._packets_card,
            self._average_card,
            self._hosts_card,
            self._bytes_card,
        ):
            cards.addWidget(card)
        layout.addLayout(cards)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)
        self.protocol_chart = ChartPanel("Protocol distribution", "Packet count by protocol")
        self.talkers_chart = ChartPanel("Top talkers", "Top hosts by total bytes")
        self.sizes_chart = ChartPanel("Packet-size distribution", "Packets by wire length")
        self.timeline_chart = ChartPanel("Traffic over time", "Bytes per time bucket")
        grid.addWidget(self.protocol_chart, 0, 0)
        grid.addWidget(self.talkers_chart, 0, 1)
        grid.addWidget(self.sizes_chart, 1, 0)
        grid.addWidget(self.timeline_chart, 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        layout.addLayout(grid)
        layout.addStretch(1)

        self.clear_data()

    def set_data(
        self,
        analytics: Analytics,
        session: CaptureSession,
        filter_descriptions: list[str],
    ) -> None:
        self._analytics = analytics
        self._total_packets = session.packet_count
        self._filters = list(filter_descriptions)
        self._packets_card.set_value(format_count(analytics.packet_count))
        self._average_card.set_value(
            f"{analytics.average_size:.0f} B" if analytics.packet_count else "\u2014"
        )
        self._hosts_card.set_value(format_count(analytics.host_count))
        self._bytes_card.set_value(format_bytes(analytics.total_bytes))
        if self._filters:
            self._filter_text.setText(
                f"Showing {analytics.packet_count:,} of {self._total_packets:,} packets  \u00b7  "
                + "  \u00b7  ".join(self._filters)
            )
            self._filter_banner.show()
        else:
            self._filter_banner.hide()
        self._dirty = True
        if self.isVisible():
            self._refresh_timer.start()

    def clear_data(self) -> None:
        self._analytics = None
        self._total_packets = 0
        self._filters = []
        self._filter_banner.hide()
        for card in (
            self._packets_card,
            self._average_card,
            self._hosts_card,
            self._bytes_card,
        ):
            card.set_value("\u2014")
        self._show_empty_messages("Open a capture to see analytics.")
        self._dirty = False

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        for chart in self._charts():
            chart.set_theme(theme)
        self._dirty = True
        if self.isVisible():
            self._refresh_timer.start()

    def showEvent(self, event) -> None:  # noqa: N802
        super().showEvent(event)
        if self._dirty:
            self._refresh_timer.start()

    def _charts(self) -> tuple[ChartPanel, ...]:
        return (
            self.protocol_chart,
            self.talkers_chart,
            self.sizes_chart,
            self.timeline_chart,
        )

    def _show_empty_messages(self, message: str) -> None:
        for chart in self._charts():
            chart.show_message(message)

    def _refresh_now(self) -> None:
        if not self.isVisible():
            return
        self._dirty = False
        analytics = self._analytics
        if analytics is None:
            self._show_empty_messages("Open a capture to see analytics.")
            return
        if analytics.packet_count == 0:
            message = (
                "No packets match the active filters."
                if self._filters
                else "This capture contains no packets."
            )
            self._show_empty_messages(message)
            return
        self.protocol_chart.plot_protocols(
            analytics.protocol_stats, len(analytics.protocol_stats)
        )
        self.talkers_chart.plot_talkers(analytics.top_talkers)
        self.sizes_chart.plot_sizes(analytics.size_bins)
        self.timeline_chart.plot_timeline(analytics.time_buckets, analytics.bucket_seconds)

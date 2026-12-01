"""Matplotlib chart panels. All series come from the analytics service."""

from __future__ import annotations

import datetime as dt
from collections.abc import Sequence

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PySide6.QtWidgets import QFrame, QLabel, QSizePolicy, QVBoxLayout, QWidget

from netrix.core.analytics import HostStat, ProtocolStat, SizeBinStat, TimeBucket
from netrix.core.formatting import format_bytes, format_duration
from netrix.ui.theme import chart_palette

_UTC = dt.timezone.utc


class ChartPanel(QFrame):
    def __init__(
        self,
        title: str,
        subtitle: str = "",
        *,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("ChartCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMinimumHeight(300)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 11, 14, 12)
        layout.setSpacing(3)
        self._title = QLabel(title)
        self._title.setObjectName("SectionTitle")
        self._subtitle = QLabel(subtitle)
        self._subtitle.setObjectName("Muted")
        self._subtitle.setWordWrap(True)
        self._figure = Figure(figsize=(4.2, 2.5), dpi=100, constrained_layout=True)
        self._canvas = FigureCanvasQTAgg(self._figure)
        self._canvas.setMinimumHeight(230)
        layout.addWidget(self._title)
        layout.addWidget(self._subtitle)
        layout.addWidget(self._canvas, 1)
        self._theme = "dark"

    def set_theme(self, theme: str) -> None:
        self._theme = theme

    def _prepare_axes(self):
        p = chart_palette(self._theme)
        self._figure.clear()
        self._figure.patch.set_facecolor(p["figure"])
        axes = self._figure.add_subplot(111)
        axes.set_facecolor(p["axes"])
        for spine in axes.spines.values():
            spine.set_color(p["border"])
        axes.tick_params(axis="both", colors=p["muted"], labelsize=8, length=3)
        axes.grid(True, color=p["grid"], linewidth=0.7, alpha=0.75)
        axes.set_axisbelow(True)
        axes.xaxis.label.set_color(p["muted"])
        axes.yaxis.label.set_color(p["muted"])
        return axes, p

    def show_message(self, message: str, subtitle: str | None = None) -> None:
        if subtitle is not None:
            self._subtitle.setText(subtitle)
        axes, p = self._prepare_axes()
        axes.set_xticks([])
        axes.set_yticks([])
        axes.grid(False)
        for spine in axes.spines.values():
            spine.set_visible(False)
        axes.text(
            0.5,
            0.5,
            message,
            ha="center",
            va="center",
            color=p["muted"],
            fontsize=9,
            transform=axes.transAxes,
            wrap=True,
        )
        self._canvas.draw_idle()

    def plot_protocols(self, stats: Sequence[ProtocolStat], total_protocols: int) -> None:
        top = list(stats[:10])
        self._subtitle.setText(
            f"Top {len(top)} of {total_protocols} protocols by packet count"
            if total_protocols > len(top)
            else "Packet count by protocol"
        )
        if not top:
            self.show_message("No packets to chart.", self._subtitle.text())
            return
        axes, p = self._prepare_axes()
        ordered = list(reversed(top))
        labels = [item.protocol for item in ordered]
        values = [item.packets for item in ordered]
        bars = axes.barh(labels, values, color=p["accent"], height=0.62)
        axes.set_xlabel("Packets")
        axes.margins(x=0.14)
        for bar, value in zip(bars, values):
            axes.text(
                bar.get_width() + max(1, max(values) * 0.015),
                bar.get_y() + bar.get_height() / 2,
                f"{value:,}",
                va="center",
                fontsize=8,
                color=p["muted"],
            )
        axes.tick_params(axis="y", labelsize=8.5)
        self._canvas.draw_idle()

    def plot_talkers(self, talkers: Sequence[HostStat]) -> None:
        top = list(talkers[:8])
        self._subtitle.setText("Top hosts by total bytes sent + received")
        if not top:
            self.show_message("No host data in the current packet set.", self._subtitle.text())
            return
        axes, p = self._prepare_axes()
        ordered = list(reversed(top))
        labels = [self._shorten(item.host, 24) for item in ordered]
        values = [item.total_bytes for item in ordered]
        bars = axes.barh(labels, values, color=p["blue"], height=0.62)
        axes.set_xlabel("Bytes")
        axes.margins(x=0.18)
        for bar, item in zip(bars, ordered):
            axes.text(
                bar.get_width() + max(1, max(values) * 0.015),
                bar.get_y() + bar.get_height() / 2,
                format_bytes(item.total_bytes),
                va="center",
                fontsize=8,
                color=p["muted"],
            )
        axes.tick_params(axis="y", labelsize=8.5)
        self._canvas.draw_idle()

    def plot_sizes(self, bins: Sequence[SizeBinStat]) -> None:
        self._subtitle.setText("Packets grouped by wire length")
        if not bins:
            self.show_message("No packet-size data available.", self._subtitle.text())
            return
        axes, p = self._prepare_axes()
        labels = [item.label for item in bins]
        values = [item.packets for item in bins]
        bars = axes.bar(labels, values, color=p["purple"], width=0.66)
        axes.set_ylabel("Packets")
        axes.margins(y=0.18)
        axes.tick_params(axis="x", labelsize=7.8, rotation=0)
        for bar, value in zip(bars, values):
            axes.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + max(0.5, max(values) * 0.015),
                f"{value:,}",
                ha="center",
                va="bottom",
                fontsize=7.8,
                color=p["muted"],
            )
        self._canvas.draw_idle()

    def plot_timeline(
        self,
        buckets: Sequence[TimeBucket],
        bucket_seconds: float | None,
    ) -> None:
        if bucket_seconds:
            self._subtitle.setText(f"Bytes per {format_duration(bucket_seconds)} bucket")
        else:
            self._subtitle.setText("Bytes over capture time")
        if not buckets:
            self.show_message(
                "No packet timestamps are available for a timeline.",
                self._subtitle.text(),
            )
            return
        axes, p = self._prepare_axes()
        x_values = list(range(len(buckets)))
        y_values = [bucket.bytes for bucket in buckets]
        if len(buckets) == 1:
            axes.bar(x_values, y_values, color=p["accent"], width=0.5)
            axes.set_xlim(-0.75, 0.75)
        else:
            axes.plot(x_values, y_values, color=p["accent"], linewidth=1.7)
            axes.fill_between(x_values, y_values, color=p["accent"], alpha=0.16)
            axes.plot(
                x_values,
                y_values,
                linestyle="none",
                marker="o",
                markersize=2.6,
                color=p["accent"],
            )
        axes.set_ylabel("Bytes")
        axes.margins(x=0.03, y=0.16)
        span = buckets[-1].end - buckets[0].start
        tick_count = min(6, len(buckets))
        step = max(1, len(buckets) // max(1, tick_count - 1)) if tick_count > 1 else 1
        tick_indices = list(range(0, len(buckets), step))
        if tick_indices[-1] != len(buckets) - 1 and len(buckets) > 1:
            tick_indices.append(len(buckets) - 1)
        labels = [self._time_label(buckets[index].start, span) for index in tick_indices]
        axes.set_xticks(tick_indices)
        axes.set_xticklabels(labels, fontsize=7.8)
        self._canvas.draw_idle()

    @staticmethod
    def _shorten(text: str, limit: int) -> str:
        return text if len(text) <= limit else text[: limit - 1] + "\u2026"

    @staticmethod
    def _time_label(timestamp: float, span: float) -> str:
        moment = dt.datetime.fromtimestamp(timestamp, tz=_UTC)
        if span > 86400 * 2:
            return moment.strftime("%m-%d")
        if span > 3600:
            return moment.strftime("%H:%M")
        return moment.strftime("%H:%M:%S")

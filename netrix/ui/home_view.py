"""Welcome screen with identity, recent captures and an empty state."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from PySide6.QtCore import QPointF, Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from netrix.app.config import VERSION
from netrix.data.settings_repository import RecentFile
from netrix.ui.widgets.common import ElidedLabel, divider

_FEATURES = (
    ("Packet table", "Browse, sort and search every captured frame without loading widgets per row."),
    ("Layer inspector", "Decode Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP and ARP metadata."),
    ("Conversations", "Compare directional packet and byte totals for each endpoint pair."),
    ("Analytics & export", "Review protocol mix, hosts and traffic over time, then export CSV or JSON."),
)


class NetworkGlyph(QWidget):
    """Decorative connection diagram; it does not display capture data."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(250, 190)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self._theme = "dark"

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        width = self.width()
        height = self.height()
        center = QPointF(width * 0.52, height * 0.52)
        radius = min(width, height) * 0.33
        accent = QColor("#2dd4bf" if self._theme == "dark" else "#0f766e")
        faint = QColor(45, 212, 191, 50) if self._theme == "dark" else QColor(15, 118, 110, 45)
        border = QColor("#35485c" if self._theme == "dark" else "#c2cedb")
        panel = QColor("#151d27" if self._theme == "dark" else "#ffffff")

        painter.setPen(QPen(faint, 1))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for scale in (1.0, 1.55, 2.05):
            painter.drawEllipse(center, radius * scale, radius * scale)

        nodes = [
            (center.x() - radius * 0.9, center.y() - radius * 0.35),
            (center.x() + radius * 0.72, center.y() - radius * 0.55),
            (center.x() + radius * 1.15, center.y() + radius * 0.45),
            (center.x() - radius * 0.25, center.y() + radius * 1.05),
            (center.x() - radius * 1.25, center.y() + radius * 0.65),
            (center.x() + radius * 0.15, center.y() - radius * 1.15),
        ]
        for index, node in enumerate(nodes):
            painter.setPen(QPen(faint, 1.2))
            painter.drawLine(center, QPointF(node[0], node[1]))
            if index + 1 < len(nodes):
                painter.drawLine(QPointF(node[0], node[1]), QPointF(nodes[index + 1][0], nodes[index + 1][1]))

        painter.setPen(QPen(border, 1))
        painter.setBrush(panel)
        painter.drawEllipse(center, 31, 31)
        painter.setPen(QPen(accent, 2))
        font = painter.font()
        font.setPixelSize(22)
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(
            int(center.x() - 12),
            int(center.y() + 8),
            "N",
        )

        for index, node in enumerate(nodes):
            color = accent if index % 2 == 0 else QColor("#60a5fa" if self._theme == "dark" else "#1d4ed8")
            painter.setPen(QPen(color, 1.5))
            painter.setBrush(QColor(color.red(), color.green(), color.blue(), 45))
            painter.drawEllipse(QPointF(node[0], node[1]), 7, 7)
        painter.end()


class RecentRow(QFrame):
    open_requested = Signal(str)
    remove_requested = Signal(str)

    def __init__(self, recent: RecentFile, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("RecentRow")
        self._path = str(recent.path)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 12, 10)
        layout.setSpacing(10)

        glyph = QLabel("PCAP")
        glyph.setObjectName("Badge")
        glyph.setFixedWidth(58)
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)

        text_box = QVBoxLayout()
        text_box.setContentsMargins(0, 0, 0, 0)
        text_box.setSpacing(2)
        name_row = QHBoxLayout()
        name_row.setContentsMargins(0, 0, 0, 0)
        name_row.setSpacing(7)
        name = QLabel(recent.display_name)
        name.setObjectName("SectionTitle")
        name_row.addWidget(name)
        if not recent.exists:
            missing = QLabel("File missing")
            missing.setObjectName("WarningBadge")
            name_row.addWidget(missing)
        name_row.addStretch(1)
        path = ElidedLabel(str(recent.path))
        path.setObjectName("Muted")
        text_box.addLayout(name_row)
        text_box.addWidget(path)

        opened = QLabel(self._format_opened(recent.opened_at))
        opened.setObjectName("Muted")
        opened.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)

        open_button = QPushButton("Open")
        open_button.setObjectName("SecondaryButton")
        open_button.clicked.connect(lambda: self.open_requested.emit(self._path))
        remove_button = QPushButton("Remove")
        remove_button.setObjectName("GhostButton")
        remove_button.clicked.connect(lambda: self.remove_requested.emit(self._path))

        layout.addWidget(glyph)
        layout.addLayout(text_box, 1)
        layout.addWidget(opened)
        layout.addWidget(open_button)
        layout.addWidget(remove_button)

    @staticmethod
    def _format_opened(value: str) -> str:
        try:
            moment = dt.datetime.fromisoformat(value)
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=dt.timezone.utc)
            return moment.astimezone().strftime("%b %d, %Y  %H:%M")
        except (ValueError, TypeError):
            return value


class HomeView(QWidget):
    open_requested = Signal()
    open_demo_requested = Signal(str)
    open_recent = Signal(str)
    remove_recent = Signal(str)
    clear_recent_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._theme = "dark"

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
        layout.setContentsMargins(30, 26, 30, 24)
        layout.setSpacing(20)

        # Hero -----------------------------------------------------------
        hero = QFrame()
        hero.setObjectName("HeroCard")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(30, 26, 20, 24)
        hero_layout.setSpacing(20)
        hero_text = QVBoxLayout()
        hero_text.setSpacing(9)
        badge = QLabel("LOCAL-FIRST  \u00b7  PCAP / PCAPNG & DIAGNOSTICS")
        badge.setObjectName("Badge")
        badge.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        title = QLabel("See what's on the wire.")
        title.setObjectName("HeroTitle")
        subtitle = QLabel(
            "Open a capture, follow TCP streams, run explainable anomaly diagnostics, "
            "and inspect protocol layers locally on your machine."
        )
        subtitle.setObjectName("HeroSubtitle")
        subtitle.setWordWrap(True)
        subtitle.setMaximumWidth(620)
        actions = QHBoxLayout()
        actions.setSpacing(10)
        self.open_button = QPushButton("Open Capture")
        self.open_button.setObjectName("PrimaryButton")
        self.open_button.setMinimumHeight(38)
        self.open_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_button.clicked.connect(self.open_requested.emit)
        actions.addWidget(self.open_button)

        demo_path = Path(__file__).resolve().parents[2] / "samples" / "netrix-demo.pcap"
        if not demo_path.is_file():
            demo_path = Path.cwd() / "samples" / "netrix-demo.pcap"
        self.demo_button = QPushButton("Try Demo Capture")
        self.demo_button.setObjectName("SecondaryButton")
        self.demo_button.setMinimumHeight(38)
        self.demo_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.demo_button.setToolTip("Load the included synthetic demo capture (samples/netrix-demo.pcap).")
        self.demo_button.clicked.connect(
            lambda _=False, p=str(demo_path): self.open_demo_requested.emit(p)
        )
        self.demo_button.setVisible(demo_path.is_file())
        actions.addWidget(self.demo_button)

        hint = QLabel("or drop a capture file anywhere in this window")
        hint.setObjectName("Muted")
        actions.addWidget(hint)
        actions.addStretch(1)
        formats = QLabel("Supports .pcap, .pcapng and .cap  \u00b7  Maximum file size is limited only by memory")
        formats.setObjectName("Muted")
        hero_text.addWidget(badge, 0, Qt.AlignmentFlag.AlignLeft)
        hero_text.addSpacing(6)
        hero_text.addWidget(title)
        hero_text.addWidget(subtitle)
        hero_text.addSpacing(8)
        hero_text.addLayout(actions)
        hero_text.addWidget(formats)
        hero_text.addStretch(1)
        hero_layout.addLayout(hero_text, 1)
        self.glyph = NetworkGlyph()
        hero_layout.addWidget(self.glyph)
        layout.addWidget(hero)

        # Feature strip --------------------------------------------------
        features = QHBoxLayout()
        features.setSpacing(12)
        for title_text, description in _FEATURES:
            card = QFrame()
            card.setObjectName("Card")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(15, 13, 15, 14)
            card_layout.setSpacing(4)
            card_title = QLabel(title_text)
            card_title.setObjectName("SectionTitle")
            card_body = QLabel(description)
            card_body.setObjectName("Muted")
            card_body.setWordWrap(True)
            card_layout.addWidget(card_title)
            card_layout.addWidget(card_body)
            card_layout.addStretch(1)
            features.addWidget(card, 1)
        layout.addLayout(features)

        # Recent files ---------------------------------------------------
        recent_header = QHBoxLayout()
        recent_title = QLabel("Recent captures")
        recent_title.setObjectName("SectionTitle")
        self._recent_count = QLabel("")
        self._recent_count.setObjectName("Muted")
        self._clear_button = QPushButton("Clear history")
        self._clear_button.setObjectName("GhostButton")
        self._clear_button.clicked.connect(self.clear_recent_requested.emit)
        recent_header.addWidget(recent_title)
        recent_header.addWidget(self._recent_count)
        recent_header.addStretch(1)
        recent_header.addWidget(self._clear_button)
        layout.addLayout(recent_header)

        self._recent_container = QWidget()
        self._recent_layout = QVBoxLayout(self._recent_container)
        self._recent_layout.setContentsMargins(0, 0, 0, 0)
        self._recent_layout.setSpacing(8)
        layout.addWidget(self._recent_container)

        layout.addWidget(divider())
        footer = QHBoxLayout()
        privacy = QLabel(
            "Local by design \u2014 captures and preferences stay on this device. "
            "Netrix never uploads packet data."
        )
        privacy.setObjectName("Muted")
        version = QLabel(f"Netrix {VERSION}")
        version.setObjectName("Muted")
        footer.addWidget(privacy)
        footer.addStretch(1)
        footer.addWidget(version)
        layout.addLayout(footer)
        layout.addStretch(1)

        self.refresh_recent([])

    def set_theme(self, theme: str) -> None:
        self._theme = theme
        self.glyph.set_theme(theme)

    def refresh_recent(self, recent_files: list[RecentFile]) -> None:
        while self._recent_layout.count():
            item = self._recent_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        if not recent_files:
            empty = QFrame()
            empty.setObjectName("Card")
            empty_layout = QVBoxLayout(empty)
            empty_layout.setContentsMargins(24, 22, 24, 22)
            empty_layout.setSpacing(5)
            empty_title = QLabel("No recent captures yet")
            empty_title.setObjectName("EmptyTitle")
            empty_body = QLabel(
                "Open a PCAP or PCAPNG file to begin. Your last captures will appear here, "
                "and missing files are clearly marked."
            )
            empty_body.setObjectName("EmptyText")
            empty_body.setWordWrap(True)
            empty_layout.addWidget(empty_title)
            empty_layout.addWidget(empty_body)
            self._recent_layout.addWidget(empty)
        else:
            for recent in recent_files:
                row = RecentRow(recent)
                row.open_requested.connect(self.open_recent.emit)
                row.remove_requested.connect(self.remove_recent.emit)
                self._recent_layout.addWidget(row)
        count = len(recent_files)
        self._recent_count.setText(f"{count} item{'s' if count != 1 else ''}" if count else "")
        self._clear_button.setVisible(bool(recent_files))

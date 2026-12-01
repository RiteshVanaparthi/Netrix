"""About, local preferences and third-party notices."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from netrix.app.config import (
    MAX_MAX_PACKETS,
    MIN_MAX_PACKETS,
    SUPPORTED_FORMAT_LABEL,
    default_data_dir,
)
from netrix.ui.widgets.common import ElidedLabel, StatCard
from netrix.version import __version__


class AboutView(QWidget):
    theme_changed = Signal(str)
    max_packets_changed = Signal(int)
    clear_recent_requested = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._updating = False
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
        layout.setContentsMargins(22, 18, 22, 20)
        layout.setSpacing(11)

        heading = QVBoxLayout()
        heading.setSpacing(2)
        title = QLabel("About & preferences")
        title.setObjectName("PageTitle")
        subtitle = QLabel(
            "Netrix is a local-first network capture analyzer and diagnostics platform "
            "supporting offline PCAP/PCAPNG inspection, optional live monitoring (with Npcap/libpcap), "
            "and a privacy-conscious AI assistant."
        )
        subtitle.setObjectName("PageSubtitle")
        subtitle.setWordWrap(True)
        heading.addWidget(title)
        heading.addWidget(subtitle)
        layout.addLayout(heading)

        cards = QHBoxLayout()
        cards.setSpacing(8)
        cards.addWidget(StatCard("Version", __version__))
        cards.addWidget(StatCard("Formats", "PCAP / PCAPNG"))
        cards.addWidget(StatCard("Network access", "Local-first (opt-in AI)"))
        cards.addWidget(StatCard("Payload handling", "Hex / ASCII only"))
        layout.addLayout(cards)

        # Preferences ---------------------------------------------------
        prefs = QFrame()
        prefs.setObjectName("Card")
        prefs_layout = QVBoxLayout(prefs)
        prefs_layout.setContentsMargins(18, 15, 18, 16)
        prefs_layout.setSpacing(9)
        prefs_title = QLabel("Preferences")
        prefs_title.setObjectName("SectionTitle")
        prefs_layout.addWidget(prefs_title)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(9)
        theme_label = QLabel("Appearance")
        theme_label.setObjectName("CardCaption")
        self._theme_combo = QComboBox()
        self._theme_combo.addItem("Dark", "dark")
        self._theme_combo.addItem("Light", "light")
        self._theme_combo.setFixedWidth(170)
        self._theme_combo.currentIndexChanged.connect(self._on_theme)
        limit_label = QLabel("Maximum packets per capture")
        limit_label.setObjectName("CardCaption")
        self._limit_spin = QSpinBox()
        self._limit_spin.setRange(MIN_MAX_PACKETS, MAX_MAX_PACKETS)
        self._limit_spin.setSingleStep(10_000)
        self._limit_spin.setGroupSeparatorShown(True)
        self._limit_spin.setSuffix(" packets")
        self._limit_spin.setFixedWidth(190)
        self._limit_spin.valueChanged.connect(self._on_limit)
        limit_note = QLabel(
            "Applies to the next capture opened. Lower limits reduce memory use on large files."
        )
        limit_note.setObjectName("Muted")
        limit_note.setWordWrap(True)
        grid.addWidget(theme_label, 0, 0)
        grid.addWidget(self._theme_combo, 0, 1)
        grid.addWidget(limit_label, 1, 0)
        grid.addWidget(self._limit_spin, 1, 1)
        grid.addWidget(limit_note, 2, 1)
        grid.setColumnStretch(2, 1)
        prefs_layout.addLayout(grid)

        data_row = QHBoxLayout()
        data_text = QVBoxLayout()
        data_text.setSpacing(1)
        data_caption = QLabel("LOCAL DATA FOLDER")
        data_caption.setObjectName("CardCaption")
        self._data_path = ElidedLabel(str(default_data_dir()))
        self._data_path.setObjectName("Muted")
        data_text.addWidget(data_caption)
        data_text.addWidget(self._data_path)
        open_folder = QPushButton("Open folder")
        open_folder.setObjectName("SecondaryButton")
        open_folder.clicked.connect(self._open_data_folder)
        clear_recent = QPushButton("Clear recent files")
        clear_recent.setObjectName("GhostButton")
        clear_recent.clicked.connect(self.clear_recent_requested.emit)
        data_row.addLayout(data_text, 1)
        data_row.addWidget(open_folder)
        data_row.addWidget(clear_recent)
        prefs_layout.addLayout(data_row)
        layout.addWidget(prefs)

        # Product and limits -------------------------------------------
        detail_grid = QGridLayout()
        detail_grid.setHorizontalSpacing(10)
        detail_grid.setVerticalSpacing(10)

        about_card = QFrame()
        about_card.setObjectName("Card")
        about_layout = QVBoxLayout(about_card)
        about_layout.setContentsMargins(18, 15, 18, 16)
        about_layout.setSpacing(6)
        about_title = QLabel("What Netrix does")
        about_title.setObjectName("SectionTitle")
        about_body = QLabel(
            "Open a local capture or monitor a live interface, browse a sortable packet table, "
            "follow TCP streams, apply display filter expressions, bookmark packets, correlate DNS, "
            "visualize network topology, run TCP and explainable anomaly diagnostics, compare captures, "
            "and export CSV, JSON, Markdown, or filtered PCAP files."
        )
        about_body.setObjectName("Muted")
        about_body.setWordWrap(True)
        supported = QLabel(f"Supported imports: {SUPPORTED_FORMAT_LABEL} (.pcap, .pcapng, .cap).")
        supported.setObjectName("Muted")
        supported.setWordWrap(True)
        about_layout.addWidget(about_title)
        about_layout.addWidget(about_body)
        about_layout.addWidget(supported)
        about_layout.addStretch(1)

        limits_card = QFrame()
        limits_card.setObjectName("Card")
        limits_layout = QVBoxLayout(limits_card)
        limits_layout.setContentsMargins(18, 15, 18, 16)
        limits_layout.setSpacing(6)
        limits_title = QLabel("Limitations")
        limits_title.setObjectName("SectionTitle")
        limits_body = QLabel(
            "\u2022 Offline file analysis requires no drivers or network access. Live monitoring "
            "requires Npcap (Windows) or libpcap and appropriate capture permissions.\n"
            "\u2022 No packet injection, active host scanning, or TLS decryption.\n"
            "\u2022 AI Assistant runs locally offline by default. Optional external AI providers "
            "are opt-in only and receive your question plus a redacted metadata summary "
            "(IPs, MACs, domains, and filenames pseudonymized), never raw PCAPs or payloads.\n"
            "\u2022 Very large captures are bounded by the configurable packet limit to protect memory."
        )
        limits_body.setObjectName("Muted")
        limits_body.setWordWrap(True)
        limits_layout.addWidget(limits_title)
        limits_layout.addWidget(limits_body)
        limits_layout.addStretch(1)

        detail_grid.addWidget(about_card, 0, 0)
        detail_grid.addWidget(limits_card, 0, 1)
        detail_grid.setColumnStretch(0, 1)
        detail_grid.setColumnStretch(1, 1)
        layout.addLayout(detail_grid)

        shortcuts_card = QFrame()
        shortcuts_card.setObjectName("Card")
        shortcuts_layout = QVBoxLayout(shortcuts_card)
        shortcuts_layout.setContentsMargins(18, 15, 18, 16)
        shortcuts_layout.setSpacing(6)
        shortcuts_title = QLabel("Keyboard shortcuts")
        shortcuts_title.setObjectName("SectionTitle")
        shortcut_text = QLabel(
            "Ctrl+O  Open capture        Ctrl+W  Close capture        Ctrl+F  Search packets\n"
            "Ctrl+Shift+X  Clear filters  Ctrl+T  Toggle theme        F1  Shortcut list\n"
            "Ctrl+Shift+P / C / J  Export packets / conversations / session\n"
            "Ctrl+1\u20130  Home / Packets / Conversations / Analytics / Topology / Diagnostics / Compare / Live / AI / About"
        )
        shortcut_text.setObjectName("Mono")
        shortcut_text.setWordWrap(True)
        shortcuts_layout.addWidget(shortcuts_title)
        shortcuts_layout.addWidget(shortcut_text)
        layout.addWidget(shortcuts_card)

        notices = QFrame()
        notices.setObjectName("Card")
        notices_layout = QVBoxLayout(notices)
        notices_layout.setContentsMargins(18, 15, 18, 16)
        notices_layout.setSpacing(5)
        notices_title = QLabel("Third-party notices")
        notices_title.setObjectName("SectionTitle")
        notices_body = QLabel(
            "Netrix is built with Python, PySide6 (Qt for Python), Scapy, Matplotlib and SQLite. "
            "These components retain their respective licenses. Capture files are processed "
            "locally and never uploaded; optional external AI only sends redacted metadata summaries."
        )
        notices_body.setObjectName("Muted")
        notices_body.setWordWrap(True)
        notices_layout.addWidget(notices_title)
        notices_layout.addWidget(notices_body)
        layout.addWidget(notices)
        layout.addStretch(1)

    def set_theme(self, theme: str) -> None:
        self._updating = True
        try:
            index = self._theme_combo.findData(theme)
            self._theme_combo.setCurrentIndex(index if index >= 0 else 0)
        finally:
            self._updating = False

    def set_max_packets(self, value: int) -> None:
        self._updating = True
        try:
            self._limit_spin.setValue(value)
        finally:
            self._updating = False

    def set_data_path(self, path: Path) -> None:
        self._data_path.setText(str(path))

    def _on_theme(self, index: int) -> None:
        if self._updating:
            return
        value = self._theme_combo.itemData(index)
        if value:
            self.theme_changed.emit(str(value))

    def _on_limit(self, value: int) -> None:
        if not self._updating:
            self.max_packets_changed.emit(int(value))

    def _open_data_folder(self) -> None:
        directory = default_data_dir()
        try:
            directory.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(directory)))

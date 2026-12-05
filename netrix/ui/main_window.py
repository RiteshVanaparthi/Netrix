"""Netrix main window: shell, navigation, menus and capture workflows."""

from __future__ import annotations

import re
from pathlib import Path

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QButtonGroup,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from netrix.app.config import (
    APP_DISPLAY_NAME,
    APP_NAME,
    FILE_DIALOG_FILTER,
    SUPPORTED_EXTENSIONS,
)
from netrix.app.controller import CaptureController
from netrix.core.packet_record import CaptureSession
from netrix.core.tcp_stream import follow_tcp_stream
from netrix.ui.about_view import AboutView
from netrix.ui.analytics_view import AnalyticsView
from netrix.ui.assistant_view import AssistantView
from netrix.ui.capture_view import CaptureView
from netrix.ui.compare_view import CompareView
from netrix.ui.conversations_view import ConversationsView
from netrix.ui.diagnostics_view import DiagnosticsView
from netrix.ui.dialogs.tcp_stream_dialog import TcpStreamDialog
from netrix.ui.home_view import HomeView
from netrix.ui.live_view import LiveView
from netrix.ui.theme import apply_palette, build_stylesheet, make_app_icon
from netrix.ui.topology_view import TopologyView
from netrix.ui.widgets.loading_overlay import LoadingOverlay
from netrix.version import __version__

(
    HOME,
    PACKETS,
    CONVERSATIONS,
    ANALYTICS,
    TOPOLOGY,
    DIAGNOSTICS,
    COMPARE,
    LIVE,
    ASSISTANT,
    ABOUT,
) = range(10)


class MainWindow(QMainWindow):
    def __init__(
        self,
        controller: CaptureController,
        *,
        smoke_mode: bool = False,
    ) -> None:
        super().__init__()
        self._controller = controller
        self._smoke_mode = smoke_mode
        self._theme = controller.get_theme()
        self._analytics_dirty = True
        self._last_directory: Path | None = controller.last_directory()

        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(make_app_icon(64))
        self.setMinimumSize(1140, 720)
        self.resize(1380, 860)
        self.setAcceptDrops(True)

        self._build_ui()
        self._build_menus()
        self._build_status_bar()
        self._connect_controller()
        self._refresh_home()
        self._set_capture_views_enabled(False)
        self._set_capture_actions_enabled(False)
        self._apply_theme(self._theme, persist=False)
        self.about_view.set_max_packets(controller.max_packets)
        self.about_view.set_data_path(controller.repository.path.parent)
        self.about_view.set_theme(self._theme)
        self.theme_button.setText(
            "Switch to light" if self._theme == "dark" else "Switch to dark"
        )
        self._navigate(HOME)
        self._center_on_screen()

    # ------------------------------------------------------------------
    # Shell
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("AppRoot")
        self.setCentralWidget(root)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(214)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(15, 18, 15, 15)
        sidebar_layout.setSpacing(5)

        brand_row = QHBoxLayout()
        brand_row.setSpacing(9)
        logo = QLabel()
        logo.setPixmap(make_app_icon(38).pixmap(QSize(38, 38)))
        logo.setFixedSize(40, 40)
        brand_text = QVBoxLayout()
        brand_text.setSpacing(0)
        brand_title = QLabel(APP_DISPLAY_NAME)
        brand_title.setObjectName("BrandTitle")
        brand_subtitle = QLabel("PACKET INTELLIGENCE")
        brand_subtitle.setObjectName("BrandSubtitle")
        brand_text.addWidget(brand_title)
        brand_text.addWidget(brand_subtitle)
        brand_row.addWidget(logo)
        brand_row.addLayout(brand_text)
        sidebar_layout.addLayout(brand_row)
        sidebar_layout.addSpacing(20)

        section_label = QLabel("WORKSPACE")
        section_label.setObjectName("CardCaption")
        sidebar_layout.addWidget(section_label)
        sidebar_layout.addSpacing(4)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        self._nav_buttons: list[QPushButton] = []
        nav_items = (
            ("Home", HOME),
            ("Packets", PACKETS),
            ("Conversations", CONVERSATIONS),
            ("Analytics", ANALYTICS),
            ("Topology", TOPOLOGY),
            ("Diagnostics", DIAGNOSTICS),
            ("Compare", COMPARE),
            ("Live Monitor", LIVE),
            ("AI Assistant", ASSISTANT),
            ("About", ABOUT),
        )
        for label, index in nav_items:
            button = QPushButton(label)
            button.setObjectName("NavButton")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.clicked.connect(lambda checked=False, page=index: self._navigate(page))
            self._nav_group.addButton(button, index)
            self._nav_buttons.append(button)
            sidebar_layout.addWidget(button)
        self._nav_buttons[PACKETS].setToolTip("Open a capture to browse packets.")
        self._nav_buttons[CONVERSATIONS].setToolTip("Open a capture to review conversations.")
        self._nav_buttons[ANALYTICS].setToolTip("Open a capture to view analytics.")
        sidebar_layout.addStretch(1)

        offline = QLabel("\u25cf  LOCAL-FIRST")
        offline.setObjectName("Muted")
        offline.setToolTip(
            "Offline file analysis and local AI make no network calls. "
            "Live capture and external AI providers are optional."
        )
        sidebar_layout.addWidget(offline)
        self.theme_button = QPushButton("Switch to light")
        self.theme_button.setObjectName("GhostButton")
        self.theme_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_button.clicked.connect(self._toggle_theme)
        sidebar_layout.addWidget(self.theme_button)
        version = QLabel(f"Netrix {__version__}")
        version.setObjectName("Muted")
        sidebar_layout.addWidget(version)

        content = QWidget()
        content.setObjectName("PageRoot")
        self._content = content
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(0, 0, 0, 0)
        content_layout.setSpacing(0)

        self._stack = QStackedWidget()
        self.home_view = HomeView()
        self.capture_view = CaptureView()
        self.conversations_view = ConversationsView()
        self.analytics_view = AnalyticsView()
        self.topology_view = TopologyView()
        self.diagnostics_view = DiagnosticsView()
        self.compare_view = CompareView()
        self.live_view = LiveView()
        self.assistant_view = AssistantView()
        self.about_view = AboutView()
        self._pages = (
            self.home_view,
            self.capture_view,
            self.conversations_view,
            self.analytics_view,
            self.topology_view,
            self.diagnostics_view,
            self.compare_view,
            self.live_view,
            self.assistant_view,
            self.about_view,
        )
        for page in self._pages:
            self._stack.addWidget(page)
        content_layout.addWidget(self._stack)

        self.overlay = LoadingOverlay(content)
        self.overlay.cancel_requested.connect(self._controller.cancel_loading)

        root_layout.addWidget(sidebar)
        root_layout.addWidget(content, 1)

        self.home_view.open_requested.connect(self._open_dialog)
        self.home_view.open_demo_requested.connect(self._open_capture)
        self.home_view.open_recent.connect(self._open_recent)
        self.home_view.remove_recent.connect(self._remove_recent)
        self.home_view.clear_recent_requested.connect(self._clear_recent)

        self.capture_view.open_requested.connect(self._open_dialog)
        self.capture_view.close_requested.connect(self._close_capture)
        self.capture_view.filters_changed.connect(self._apply_filter)
        self.capture_view.clear_filters_requested.connect(self._clear_filters)
        self.capture_view.export_packets_requested.connect(self._export_packets)
        self.capture_view.export_pcap_requested.connect(self._export_pcap)
        self.capture_view.export_conversations_requested.connect(self._export_conversations)
        self.capture_view.export_session_requested.connect(self._export_session)
        self.capture_view.follow_tcp_stream_requested.connect(self._follow_tcp_stream)
        self.capture_view.bookmark_toggle_requested.connect(self._toggle_bookmark)
        self.capture_view.bookmark_note_requested.connect(self._edit_bookmark_note)

        self.topology_view.filter_host_requested.connect(self._filter_host_from_topology)
        self.diagnostics_view.jump_to_packet_requested.connect(self._jump_to_packet)
        self.diagnostics_view.filter_packets_requested.connect(self._filter_packet_subset)
        self.live_view.open_captured_file_requested.connect(self._open_capture)
        self.assistant_view.apply_display_filter_requested.connect(self._apply_display_filter_from_ai)

        self.conversations_view.filter_conversation_requested.connect(
            self._filter_to_conversation
        )
        self.conversations_view.clear_filter_requested.connect(
            self._controller.clear_conversation_filter
        )
        self.conversations_view.export_requested.connect(self._export_conversations)

        self.about_view.theme_changed.connect(self._set_theme_from_settings)
        self.about_view.max_packets_changed.connect(self._set_max_packets)
        self.about_view.clear_recent_requested.connect(self._clear_recent)

    def _build_menus(self) -> None:
        menu_bar = self.menuBar()
        file_menu = menu_bar.addMenu("&File")
        self._open_action = QAction("Open Capture\u2026", self)
        self._open_action.setShortcut(QKeySequence.StandardKey.Open)
        self._open_action.triggered.connect(self._open_dialog)
        self._close_action = QAction("Close Capture", self)
        self._close_action.setShortcut(QKeySequence("Ctrl+W"))
        self._close_action.triggered.connect(self._close_capture)
        self._export_packets_action = QAction("Export Filtered Packets to CSV\u2026", self)
        self._export_packets_action.setShortcut(QKeySequence("Ctrl+Shift+P"))
        self._export_packets_action.triggered.connect(self._export_packets)
        self._export_conversations_action = QAction("Export Conversations to CSV\u2026", self)
        self._export_conversations_action.setShortcut(QKeySequence("Ctrl+Shift+C"))
        self._export_conversations_action.triggered.connect(self._export_conversations)
        self._export_session_action = QAction("Export Session Summary to JSON\u2026", self)
        self._export_session_action.setShortcut(QKeySequence("Ctrl+Shift+J"))
        self._export_session_action.triggered.connect(self._export_session)
        exit_action = QAction("Exit", self)
        exit_action.setShortcut(QKeySequence("Ctrl+Q"))
        exit_action.triggered.connect(self.close)
        file_menu.addAction(self._open_action)
        file_menu.addAction(self._close_action)
        file_menu.addSeparator()
        file_menu.addAction(self._export_packets_action)
        file_menu.addAction(self._export_conversations_action)
        file_menu.addAction(self._export_session_action)
        file_menu.addSeparator()
        file_menu.addAction(exit_action)

        view_menu = menu_bar.addMenu("&View")
        shortcuts = {
            HOME: "Ctrl+1",
            PACKETS: "Ctrl+2",
            CONVERSATIONS: "Ctrl+3",
            ANALYTICS: "Ctrl+4",
            TOPOLOGY: "Ctrl+5",
            DIAGNOSTICS: "Ctrl+6",
            COMPARE: "Ctrl+7",
            LIVE: "Ctrl+8",
            ASSISTANT: "Ctrl+9",
            ABOUT: "Ctrl+0",
        }
        names = {
            HOME: "Home",
            PACKETS: "Packets",
            CONVERSATIONS: "Conversations",
            ANALYTICS: "Analytics",
            TOPOLOGY: "Topology",
            DIAGNOSTICS: "Diagnostics",
            COMPARE: "Compare Captures",
            LIVE: "Live Monitor",
            ASSISTANT: "AI Assistant",
            ABOUT: "About & Preferences",
        }
        for index in (
            HOME,
            PACKETS,
            CONVERSATIONS,
            ANALYTICS,
            TOPOLOGY,
            DIAGNOSTICS,
            COMPARE,
            LIVE,
            ASSISTANT,
            ABOUT,
        ):
            action = QAction(names[index], self)
            action.setShortcut(QKeySequence(shortcuts[index]))
            action.triggered.connect(lambda checked=False, page=index: self._navigate(page))
            view_menu.addAction(action)
        view_menu.addSeparator()
        self._search_action = QAction("Focus Packet Search", self)
        self._search_action.setShortcut(QKeySequence.StandardKey.Find)
        self._search_action.triggered.connect(self._focus_search)
        self._clear_filters_action = QAction("Clear Filters", self)
        self._clear_filters_action.setShortcut(QKeySequence("Ctrl+Shift+X"))
        self._clear_filters_action.triggered.connect(self._clear_filters)
        self._bookmark_action = QAction("Toggle Packet Bookmark", self)
        self._bookmark_action.setShortcut(QKeySequence("Ctrl+B"))
        self._bookmark_action.triggered.connect(self._bookmark_current_packet)
        self._follow_tcp_action = QAction("Follow TCP Stream", self)
        self._follow_tcp_action.setShortcut(QKeySequence("Ctrl+Shift+T"))
        self._follow_tcp_action.triggered.connect(self._follow_current_tcp_stream)
        self._theme_action = QAction("Toggle Theme", self)
        self._theme_action.setShortcut(QKeySequence("Ctrl+T"))
        self._theme_action.triggered.connect(self._toggle_theme)
        view_menu.addAction(self._search_action)
        view_menu.addAction(self._clear_filters_action)
        view_menu.addAction(self._bookmark_action)
        view_menu.addAction(self._follow_tcp_action)
        view_menu.addSeparator()
        view_menu.addAction(self._theme_action)

        help_menu = menu_bar.addMenu("&Help")
        shortcuts_action = QAction("Keyboard Shortcuts", self)
        shortcuts_action.setShortcut(QKeySequence("F1"))
        shortcuts_action.triggered.connect(self._show_shortcuts)
        about_action = QAction("About Netrix", self)
        about_action.triggered.connect(lambda: self._navigate(ABOUT))
        help_menu.addAction(shortcuts_action)
        help_menu.addAction(about_action)

    def _build_status_bar(self) -> None:
        self._status_visible = QLabel("No capture loaded")
        self._status_file = QLabel("")
        self.statusBar().addPermanentWidget(self._status_visible)
        self.statusBar().addPermanentWidget(self._status_file)
        self.statusBar().showMessage("Ready \u00b7 Open a PCAP or PCAPNG capture to begin.")

    def _connect_controller(self) -> None:
        self._controller.loading_started.connect(self._on_loading_started)
        self._controller.loading_progress.connect(self._on_loading_progress)
        self._controller.capture_loaded.connect(self._on_capture_loaded)
        self._controller.capture_closed.connect(self._on_capture_closed)
        self._controller.loading_failed.connect(self._on_loading_failed)
        self._controller.loading_cancelled.connect(self._on_loading_cancelled)
        self._controller.filter_changed.connect(self._on_filter_changed)
        self._controller.bookmarks_changed.connect(self._on_bookmarks_changed)
        self._controller.recent_changed.connect(self._refresh_home)
        self._controller.busy_changed.connect(self._on_busy_changed)

    # ------------------------------------------------------------------
    # Navigation and theme
    # ------------------------------------------------------------------
    def _navigate(self, page: int) -> None:
        capture_pages = (PACKETS, CONVERSATIONS, ANALYTICS, TOPOLOGY, DIAGNOSTICS, COMPARE, ASSISTANT)
        if page in capture_pages and self._controller.session is None:
            return
        if page == ANALYTICS and self._controller.session is not None:
            self._refresh_analytics()
        elif page == TOPOLOGY and self._controller.session is not None:
            self.topology_view.set_records(self._controller.visible_records)
        elif page == DIAGNOSTICS and self._controller.session is not None:
            self.diagnostics_view.set_records(
                self._controller.visible_records,
                capture_name=self._controller.session.file_name,
                bookmarked_numbers=set(self._controller.bookmarks),
            )
        elif page == ASSISTANT and self._controller.session is not None:
            pkt = self.capture_view.current_packet()
            stream = (
                follow_tcp_stream(self._controller.session.records, seed_record=pkt)
                if pkt is not None and pkt.is_tcp
                else None
            )
            self.assistant_view.set_context(
                self._controller.visible_records,
                capture_name=self._controller.session.file_name,
                selected_stream=stream,
            )
        self._stack.setCurrentIndex(page)
        self._nav_buttons[page].setChecked(True)
        if page == HOME:
            self._refresh_home()
        elif page == CONVERSATIONS:
            self.conversations_view.set_active_filter(self._controller.conversation_label)
        elif page == PACKETS and self._controller.session is not None:
            self.capture_view.setFocus()
        self._update_clear_filter_action()

    def _toggle_theme(self) -> None:
        self._set_theme("light" if self._theme == "dark" else "dark")

    def _set_theme_from_settings(self, theme: str) -> None:
        if theme != self._theme:
            self._set_theme(theme)

    def _set_theme(self, theme: str, *, persist: bool = True) -> None:
        if theme not in {"dark", "light"}:
            theme = "dark"
        self._apply_theme(theme, persist=persist)
        if self._controller.session is not None:
            self._analytics_dirty = True
            if self._stack.currentIndex() == ANALYTICS:
                self._refresh_analytics()
        self.about_view.set_theme(theme)

    def _apply_theme(self, theme: str, *, persist: bool) -> None:
        self._theme = theme
        app = QApplication.instance()
        if app is not None:
            app.setStyleSheet(build_stylesheet(theme))
            apply_palette(app, theme)
        self.capture_view.set_theme(theme)
        self.conversations_view.set_theme(theme)
        self.analytics_view.set_theme(theme)
        self.topology_view.set_theme(theme)
        self.home_view.set_theme(theme)
        self.overlay.set_theme(theme)
        self.theme_button.setText(
            "Switch to light" if theme == "dark" else "Switch to dark"
        )
        if persist:
            self._controller.set_theme(theme)

    def _set_capture_views_enabled(self, enabled: bool) -> None:
        for page in (PACKETS, CONVERSATIONS, ANALYTICS, TOPOLOGY, DIAGNOSTICS, COMPARE, ASSISTANT):
            self._nav_buttons[page].setEnabled(enabled)
            self._nav_buttons[page].setToolTip(
                "" if enabled else "Open a capture to enable this view."
            )

    def _set_capture_actions_enabled(self, enabled: bool) -> None:
        for action in (
            self._close_action,
            self._export_packets_action,
            self._export_conversations_action,
            self._export_session_action,
            self._search_action,
            self._bookmark_action,
            self._follow_tcp_action,
        ):
            action.setEnabled(enabled)
        self._update_clear_filter_action()
        self._set_capture_views_enabled(enabled)

    def _update_clear_filter_action(self) -> None:
        has_session = self._controller.session is not None
        active = has_session and (
            self._controller.filter.is_active()
            or self._controller.conversation_label is not None
        )
        self._clear_filters_action.setEnabled(active)

    # ------------------------------------------------------------------
    # Capture workflows
    # ------------------------------------------------------------------
    def _open_dialog(self) -> None:
        if self._controller.is_busy:
            QMessageBox.information(
                self,
                "Capture in progress",
                "A capture is already being parsed. Cancel it before opening another file.",
            )
            return
        start_dir = str(self._last_directory) if self._last_directory else str(Path.home())
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open capture",
            start_dir,
            FILE_DIALOG_FILTER,
        )
        if path:
            self._open_capture(path)

    def open_capture_path(self, path: str | Path) -> None:
        """Public entry point used by the CLI and drag/drop."""
        self._open_capture(path)

    def _open_capture(self, path: str | Path) -> None:
        candidate = Path(path)
        if not candidate.exists():
            QMessageBox.warning(
                self,
                "File not found",
                f"The selected capture no longer exists:\n{candidate}",
            )
            return
        self._last_directory = candidate.parent
        self._analytics_dirty = True
        self._controller.load_capture(candidate)

    def _open_recent(self, path: str) -> None:
        candidate = Path(path)
        if not candidate.is_file():
            answer = QMessageBox.question(
                self,
                "Recent file is missing",
                f"This recent capture can no longer be found:\n{candidate}\n\n"
                "Remove it from the recent list?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if answer == QMessageBox.StandardButton.Yes:
                self._controller.remove_recent(candidate)
            return
        self._open_capture(candidate)

    def _remove_recent(self, path: str) -> None:
        self._controller.remove_recent(path)
        self.statusBar().showMessage("Removed capture from recent history.", 5000)

    def _clear_recent(self) -> None:
        if not self._controller.recent_files():
            return
        answer = QMessageBox.question(
            self,
            "Clear recent captures",
            "Remove all entries from the recent capture list? The capture files are not deleted.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self._controller.clear_recent()
            self.statusBar().showMessage("Recent capture history cleared.", 5000)

    def _close_capture(self) -> None:
        if self._controller.session is None:
            return
        self._controller.close_capture()

    def _focus_search(self) -> None:
        if self._controller.session is None:
            return
        self._navigate(PACKETS)
        self.capture_view.focus_search()

    def _apply_filter(self, criteria) -> None:
        self._controller.set_filter(criteria)

    def _clear_filters(self) -> None:
        if self._controller.session is None:
            return
        self._controller.clear_filters()
        self.statusBar().showMessage("Filters cleared.", 5000)

    def _filter_to_conversation(self, conversation) -> None:
        self._navigate(PACKETS)
        self._controller.select_conversation(conversation)
        self.statusBar().showMessage(
            f"Showing packets for {conversation.endpoint_a.display} "
            f"\u2194 {conversation.endpoint_b.display}.",
            6000,
        )

    # ------------------------------------------------------------------
    # Controller events
    # ------------------------------------------------------------------
    def _on_loading_started(self, filename: str) -> None:
        self.overlay.start(Path(filename).name)
        self.statusBar().showMessage(f"Parsing {Path(filename).name}\u2026")
        self._open_action.setEnabled(False)

    def _on_loading_progress(self, percent: int, message: str) -> None:
        self.overlay.set_progress(percent, message)
        self.statusBar().showMessage(message)

    def _on_busy_changed(self, busy: bool) -> None:
        self._open_action.setEnabled(not busy)
        if busy:
            for action in (
                self._close_action,
                self._export_packets_action,
                self._export_conversations_action,
                self._export_session_action,
            ):
                action.setEnabled(False)
        else:
            self._set_capture_actions_enabled(self._controller.session is not None)

    def _on_capture_loaded(self, session: CaptureSession) -> None:
        self.overlay.finish()
        self.capture_view.set_session(session, self._controller.protocol_options)
        self.capture_view.set_bookmarks(self._controller.bookmarks)
        self.conversations_view.set_conversations(self._controller.conversations)
        self.conversations_view.set_active_filter(None)
        self.compare_view.set_baseline(session)
        self._analytics_dirty = True
        self._set_capture_views_enabled(True)
        self._set_capture_actions_enabled(True)
        self._navigate(PACKETS)
        self._status_visible.setText(f"Visible: {session.packet_count:,} / {session.packet_count:,}")
        self._status_file.setText(session.file_name)
        self._status_file.setToolTip(str(session.path))
        self.setWindowTitle(f"{APP_NAME} \u2014 {session.file_name}")
        warning_note = (
            f" \u00b7 {session.malformed_packets:,} skipped malformed"
            if session.malformed_packets
            else ""
        )
        self.statusBar().showMessage(
            f"Loaded {session.packet_count:,} packets from {session.file_name} "
            f"in {session.parse_seconds:.2f}s{warning_note}.",
            10000,
        )
        self._refresh_home()

    def _on_capture_closed(self) -> None:
        self.overlay.finish()
        self.capture_view.clear_capture()
        self.conversations_view.clear_conversations()
        self.conversations_view.set_active_filter(None)
        self.analytics_view.clear_data()
        self.compare_view.set_baseline(None)
        self._analytics_dirty = True
        self._set_capture_views_enabled(False)
        self._set_capture_actions_enabled(False)
        self._navigate(HOME)
        self._status_visible.setText("No capture loaded")
        self._status_file.setText("")
        self._status_file.setToolTip("")
        self.setWindowTitle(APP_NAME)
        self.statusBar().showMessage("Capture closed.", 5000)

    def _on_loading_failed(self, message: str) -> None:
        self.overlay.finish()
        self._open_action.setEnabled(True)
        self._set_capture_actions_enabled(self._controller.session is not None)
        self.statusBar().showMessage("Capture could not be loaded.", 8000)
        if not self._smoke_mode:
            QMessageBox.critical(self, "Could not open capture", message)

    def _on_loading_cancelled(self) -> None:
        self.overlay.finish()
        self._open_action.setEnabled(True)
        self._set_capture_actions_enabled(self._controller.session is not None)
        self.statusBar().showMessage("Capture loading cancelled.", 5000)

    def _on_filter_changed(self) -> None:
        session = self._controller.session
        if session is None:
            return
        self.capture_view.apply_filter_results(
            self._controller.filtered_indices,
            self._controller.filter,
            self._controller.conversation_label,
        )
        self.conversations_view.set_active_filter(self._controller.conversation_label)
        self._analytics_dirty = True
        if self._stack.currentIndex() == ANALYTICS:
            self._refresh_analytics()
        visible = len(self._controller.filtered_indices)
        self._status_visible.setText(f"Visible: {visible:,} / {session.packet_count:,}")
        self.statusBar().showMessage(
            f"Showing {visible:,} of {session.packet_count:,} packets."
        )
        self._update_clear_filter_action()

    def _refresh_analytics(self) -> None:
        session = self._controller.session
        if session is None:
            self.analytics_view.clear_data()
            return
        self.analytics_view.set_data(
            self._controller.analytics,
            session,
            self._controller.filter_descriptions,
        )
        self._analytics_dirty = False

    def _refresh_home(self) -> None:
        self.home_view.refresh_recent(self._controller.recent_files())

    def _set_max_packets(self, value: int) -> None:
        self._controller.set_max_packets(value)
        self.statusBar().showMessage(
            f"Packet limit set to {value:,} for the next capture.", 5000
        )

    # ------------------------------------------------------------------
    # Exports
    # ------------------------------------------------------------------
    def _default_export_path(self, suffix: str) -> str:
        session = self._controller.session
        directory = (
            session.path.parent
            if session is not None
            else (self._last_directory or Path.home())
        )
        stem = session.path.stem if session is not None else "netrix-session"
        return str(directory / f"{stem}{suffix}")

    def _ask_save_path(self, title: str, default: str, file_filter: str) -> str:
        path, _ = QFileDialog.getSaveFileName(
            self, title, default, file_filter
        )
        if path and not Path(path).suffix:
            match = re.search(r"\*(\.[A-Za-z0-9]+)", file_filter)
            path += match.group(1) if match else ""
        return path

    def _export_packets(self) -> None:
        if self._controller.session is None:
            return
        path = self._ask_save_path(
            "Export filtered packet summaries",
            self._default_export_path("-packets.csv"),
            "CSV files (*.csv)",
        )
        if not path:
            return
        try:
            result = self._controller.export_packets_csv(path)
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.statusBar().showMessage(
            f"Exported {result.row_count:,} packet rows to {result.path}.", 8000
        )
        QMessageBox.information(
            self,
            "Export complete",
            f"Exported {result.row_count:,} filtered packet rows to:\n{result.path}",
        )

    def _export_pcap(self) -> None:
        if self._controller.session is None:
            return
        path = self._ask_save_path(
            "Export filtered packets to PCAP",
            self._default_export_path("-filtered.pcap"),
            "PCAP files (*.pcap)",
        )
        if not path:
            return
        try:
            result = self._controller.export_packets_pcap(path)
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.statusBar().showMessage(
            f"Exported {result.row_count:,} packets to {result.path}.", 8000
        )
        QMessageBox.information(
            self,
            "Export complete",
            f"Exported {result.row_count:,} filtered packets to:\n{result.path}",
        )

    # ------------------------------------------------------------------
    # Advanced workflows: Follow TCP Stream, Bookmarks, Navigation
    # ------------------------------------------------------------------
    def _on_bookmarks_changed(self) -> None:
        self.capture_view.set_bookmarks(self._controller.bookmarks)

    def _toggle_bookmark(self, packet_number: int) -> None:
        added = self._controller.toggle_bookmark(packet_number)
        self.statusBar().showMessage(
            f"Packet #{packet_number} {'bookmarked' if added else 'bookmark removed'}.",
            4000,
        )

    def _bookmark_current_packet(self) -> None:
        pkt = self.capture_view.current_packet()
        if pkt is not None:
            self._toggle_bookmark(pkt.number)

    def _follow_current_tcp_stream(self) -> None:
        pkt = self.capture_view.current_packet()
        if pkt is not None and pkt.is_tcp:
            self._follow_tcp_stream(pkt)

    def _edit_bookmark_note(self, packet_number: int) -> None:
        current = self._controller.bookmark_note(packet_number)
        note, ok = QInputDialog.getText(
            self,
            f"Bookmark Note — Packet #{packet_number}",
            "Investigation note:",
            text=current,
        )
        if ok:
            self._controller.set_bookmark_note(packet_number, note)
            self.statusBar().showMessage(f"Saved note for packet #{packet_number}.", 4000)

    def _follow_tcp_stream(self, record) -> None:
        if self._controller.session is None:
            return
        stream = follow_tcp_stream(self._controller.session.records, seed_record=record)
        if stream is None:
            QMessageBox.information(self, "Follow TCP Stream", "Selected packet is not part of a TCP stream.")
            return
        dialog = TcpStreamDialog(stream, parent=self)
        dialog.filter_to_stream_requested.connect(
            lambda nums: self._filter_packet_subset(
                (frozenset(nums), f"TCP Stream {stream.client_endpoint} \u2194 {stream.server_endpoint}")
            )
        )
        dialog.exec()

    def _jump_to_packet(self, packet_number: int) -> None:
        self._navigate(PACKETS)
        if not self.capture_view.select_packet_number(packet_number):
            self.statusBar().showMessage(
                f"Packet #{packet_number} is hidden by current filters.", 5000
            )

    def _filter_packet_subset(self, payload: object) -> None:
        if self._controller.session is None:
            return
        numbers, label = payload  # type: ignore[misc]
        self._controller._conversation_numbers = frozenset(numbers)
        self._controller._conversation_label = str(label)
        self._controller._recompute()
        self._navigate(PACKETS)

    def _filter_host_from_topology(self, host: str) -> None:
        self._navigate(PACKETS)
        self.capture_view.set_display_filter(f"ip.addr == {host}")

    def _apply_display_filter_from_ai(self, expression: str) -> None:
        self._navigate(PACKETS)
        self.capture_view.set_display_filter(expression)

    def _export_conversations(self) -> None:
        if self._controller.session is None:
            return
        path = self._ask_save_path(
            "Export conversation summaries",
            self._default_export_path("-conversations.csv"),
            "CSV files (*.csv)",
        )
        if not path:
            return
        try:
            result = self._controller.export_conversations_csv(path)
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.statusBar().showMessage(
            f"Exported {result.row_count:,} conversations to {result.path}.", 8000
        )
        QMessageBox.information(
            self,
            "Export complete",
            f"Exported {result.row_count:,} conversation summaries (all capture traffic) to:\n"
            f"{result.path}",
        )

    def _export_session(self) -> None:
        if self._controller.session is None:
            return
        path = self._ask_save_path(
            "Export session summary",
            self._default_export_path("-session.json"),
            "JSON files (*.json)",
        )
        if not path:
            return
        try:
            result = self._controller.export_session_json(path)
        except Exception as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self.statusBar().showMessage(f"Session summary written to {result.path}.", 8000)
        QMessageBox.information(
            self,
            "Export complete",
            f"Session summary written to:\n{result.path}",
        )

    # ------------------------------------------------------------------
    # Dialogs and events
    # ------------------------------------------------------------------
    def _show_shortcuts(self) -> None:
        dialog = QDialog(self)
        dialog.setWindowTitle("Keyboard shortcuts")
        dialog.setMinimumWidth(470)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(10)
        title = QLabel("Keyboard shortcuts")
        title.setObjectName("SectionTitle")
        body = QLabel(
            "Ctrl+O\tOpen capture\n"
            "Ctrl+W\tClose capture\n"
            "Ctrl+F\tFocus packet search\n"
            "Ctrl+B\tToggle bookmark on selected packet\n"
            "Ctrl+Shift+T\tFollow TCP stream of selected packet\n"
            "Ctrl+Shift+X\tClear filters and conversation filter\n"
            "Ctrl+Shift+P\tExport filtered packets to CSV\n"
            "Ctrl+Shift+C\tExport conversations to CSV\n"
            "Ctrl+Shift+J\tExport session summary to JSON\n"
            "Ctrl+T\tToggle dark/light theme\n"
            "Ctrl+1\u20130\tHome / Packets / Conversations / Analytics / Topology / Diagnostics / Compare / Live / AI / About\n"
            "F1\tThis shortcut list"
        )
        body.setObjectName("Mono")
        body.setWordWrap(True)
        note = QLabel(
            "Click a column header to sort. Double-click a conversation to filter packets to it."
        )
        note.setObjectName("Muted")
        note.setWordWrap(True)
        close = QPushButton("Close")
        close.setObjectName("PrimaryButton")
        close.clicked.connect(dialog.accept)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(close)
        layout.addWidget(title)
        layout.addWidget(body)
        layout.addWidget(note)
        layout.addLayout(row)
        dialog.exec()

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if self._controller.is_busy:
            event.ignore()
            return
        urls = event.mimeData().urls() if event.mimeData().hasUrls() else []
        for url in urls:
            if url.isLocalFile() and Path(url.toLocalFile()).suffix.lower() in SUPPORTED_EXTENSIONS:
                event.acceptProposedAction()
                return
        event.ignore()

    def dropEvent(self, event) -> None:  # noqa: N802
        for url in event.mimeData().urls():
            if url.isLocalFile():
                candidate = Path(url.toLocalFile())
                if candidate.suffix.lower() in SUPPORTED_EXTENSIONS:
                    event.acceptProposedAction()
                    self._open_capture(candidate)
                    return
        event.ignore()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)

    def _center_on_screen(self) -> None:
        screen = QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        frame = self.frameGeometry()
        frame.moveCenter(available.center())
        self.move(frame.topLeft())

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._controller.is_busy:
            answer = QMessageBox.question(
                self,
                "Capture is still loading",
                "A capture is still being parsed. Cancel it and exit Netrix?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        self.live_view.shutdown()
        self._controller.shutdown()
        event.accept()

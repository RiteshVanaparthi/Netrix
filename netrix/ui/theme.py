"""Visual theme: restrained dark/light stylesheets, fonts and app icon."""

from __future__ import annotations

from string import Template

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import (
    QBrush,
    QColor,
    QFont,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPalette,
    QPen,
    QPixmap,
    QRadialGradient,
)


class ThemeColors:
    def __init__(self, **values: str) -> None:
        self.__dict__.update(values)

    def __getitem__(self, key: str) -> str:
        return getattr(self, key)


DARK = ThemeColors(
    name="dark",
    bg="#0f141a",
    bg_alt="#121922",
    panel="#151d27",
    panel_alt="#1a2430",
    panel_raised="#1d2836",
    header="#0c1117",
    border="#263342",
    border_strong="#35485c",
    text="#e6edf5",
    text_strong="#f6f9fc",
    muted="#91a4b8",
    muted_strong="#b3c2d1",
    accent="#2dd4bf",
    accent_hover="#5eead4",
    accent_text="#04231f",
    accent_soft="rgba(45, 212, 191, 0.12)",
    accent_soft_strong="rgba(45, 212, 191, 0.20)",
    selection="#173e3c",
    selection_text="#eafffb",
    danger="#f87171",
    warning="#fbbf24",
    success="#4ade80",
    blue="#60a5fa",
    purple="#a78bfa",
    mono_bg="#0b1016",
    header_hover="#202c3a",
    chart_grid="#2b3a4b",
    shadow="rgba(0, 0, 0, 0.35)",
)

LIGHT = ThemeColors(
    name="light",
    bg="#f2f5f8",
    bg_alt="#eef2f6",
    panel="#ffffff",
    panel_alt="#f7f9fb",
    panel_raised="#ffffff",
    header="#ffffff",
    border="#dbe3ec",
    border_strong="#c2cedb",
    text="#172533",
    text_strong="#0b1723",
    muted="#5e7184",
    muted_strong="#40566b",
    accent="#0f766e",
    accent_hover="#0d9488",
    accent_text="#ffffff",
    accent_soft="rgba(15, 118, 110, 0.10)",
    accent_soft_strong="rgba(15, 118, 110, 0.18)",
    selection="#d9f1ee",
    selection_text="#0c3f3a",
    danger="#b42318",
    warning="#a16207",
    success="#15803d",
    blue="#1d4ed8",
    purple="#6d28d9",
    mono_bg="#f8fafc",
    header_hover="#eef3f8",
    chart_grid="#d9e2eb",
    shadow="rgba(15, 23, 42, 0.12)",
)


def colors_for(theme: str) -> ThemeColors:
    return LIGHT if theme == "light" else DARK


_STYLESHEET = Template(
    """
* {
    font-family: "Segoe UI", "Segoe UI Variable", "Inter", sans-serif;
    font-size: 10pt;
    color: $text;
}
QWidget {
    background-color: transparent;
}
QMainWindow, QWidget#AppRoot, QWidget#PageRoot {
    background-color: $bg;
}
QDialog, QMessageBox {
    background-color: $bg;
}
QLabel {
    background: transparent;
}
QLabel#BrandTitle {
    font-size: 19pt;
    font-weight: 800;
    letter-spacing: 3px;
    color: $text_strong;
}
QLabel#BrandSubtitle {
    font-size: 8.5pt;
    color: $muted;
    letter-spacing: 0.4px;
}
QLabel#PageTitle {
    font-size: 22pt;
    font-weight: 700;
    color: $text_strong;
}
QLabel#PageSubtitle {
    font-size: 10pt;
    color: $muted;
}
QLabel#HeroTitle {
    font-size: 30pt;
    font-weight: 800;
    color: $text_strong;
}
QLabel#HeroSubtitle {
    font-size: 11pt;
    color: $muted;
}
QLabel#SectionTitle {
    font-size: 12.5pt;
    font-weight: 650;
    color: $text_strong;
}
QLabel#CardCaption {
    font-size: 8.5pt;
    font-weight: 600;
    color: $muted;
    letter-spacing: 0.4px;
}
QLabel#CardValue {
    font-size: 15pt;
    font-weight: 650;
    color: $text_strong;
}
QLabel#Muted {
    color: $muted;
}
QLabel#Badge {
    background-color: $accent_soft;
    color: $accent;
    border: 1px solid $accent_soft_strong;
    border-radius: 9px;
    padding: 2px 9px;
    font-size: 8.5pt;
    font-weight: 600;
}
QLabel#WarningBadge {
    background-color: rgba(251, 191, 36, 0.12);
    color: $warning;
    border: 1px solid rgba(251, 191, 36, 0.32);
    border-radius: 9px;
    padding: 2px 9px;
    font-size: 8.5pt;
    font-weight: 600;
}
QLabel#EmptyTitle {
    font-size: 13pt;
    font-weight: 650;
    color: $text_strong;
}
QLabel#EmptyText {
    color: $muted;
    font-size: 9.5pt;
}
QLabel#StatValue {
    font-size: 15pt;
    font-weight: 650;
    color: $text_strong;
}
QLabel#Mono {
    font-family: "Cascadia Mono", "Consolas", "Courier New", monospace;
    color: $muted_strong;
}
QFrame#Sidebar {
    background-color: $header;
    border-right: 1px solid $border;
}
QFrame#Card, QFrame#StatCard, QFrame#ChartCard, QFrame#RecentRow, QFrame#EmptyPanel {
    background-color: $panel;
    border: 1px solid $border;
    border-radius: 12px;
}
QFrame#HeroCard {
    background-color: $panel;
    border: 1px solid $border;
    border-radius: 16px;
}
QFrame#FilterPanel {
    background-color: $panel_alt;
    border: 1px solid $border;
    border-radius: 10px;
}
QFrame#Banner {
    background-color: $accent_soft;
    border: 1px solid $accent_soft_strong;
    border-radius: 9px;
}
QFrame#Toolbar {
    background-color: $panel;
    border: 1px solid $border;
    border-radius: 10px;
}
QFrame#Inspector {
    background-color: $panel;
    border: 1px solid $border;
    border-radius: 10px;
}
QFrame#LoadingCard {
    background-color: $panel;
    border: 1px solid $border_strong;
    border-radius: 14px;
}
QLabel#OverlayTitle {
    font-size: 15pt;
    font-weight: 700;
    color: $text_strong;
}
QFrame#Divider {
    background-color: $border;
    max-height: 1px;
    min-height: 1px;
    border: none;
}
QPushButton {
    background-color: $panel_alt;
    color: $text;
    border: 1px solid $border;
    border-radius: 7px;
    padding: 6px 13px;
    font-weight: 500;
}
QPushButton:hover {
    background-color: $panel_raised;
    border-color: $border_strong;
}
QPushButton:pressed {
    background-color: $accent_soft;
}
QPushButton:disabled {
    color: $muted;
    background-color: $bg_alt;
    border-color: $border;
}
QPushButton#PrimaryButton {
    background-color: $accent;
    color: $accent_text;
    border: 1px solid $accent;
    font-weight: 700;
    padding: 8px 18px;
}
QPushButton#PrimaryButton:hover {
    background-color: $accent_hover;
    border-color: $accent_hover;
}
QPushButton#SecondaryButton {
    background-color: $panel;
    color: $text;
}
QPushButton#GhostButton {
    background-color: transparent;
    border: 1px solid transparent;
    color: $muted_strong;
    padding: 5px 9px;
}
QPushButton#GhostButton:hover {
    color: $text;
    background-color: $accent_soft;
    border-color: $accent_soft_strong;
}
QPushButton#DangerButton {
    background-color: transparent;
    color: $danger;
    border: 1px solid $border;
}
QPushButton#DangerButton:hover {
    background-color: rgba(248, 113, 113, 0.10);
    border-color: $danger;
}
QPushButton#NavButton {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 8px;
    color: $muted_strong;
    text-align: left;
    padding: 9px 12px;
    font-size: 10pt;
    font-weight: 550;
}
QPushButton#NavButton:hover {
    background-color: $panel_alt;
    color: $text;
}
QPushButton#NavButton:checked {
    background-color: $accent_soft;
    color: $accent;
    border-color: $accent_soft_strong;
    font-weight: 650;
}
QPushButton#NavButton:disabled {
    color: $muted;
    background-color: transparent;
}
QToolButton {
    background-color: transparent;
    border: 1px solid transparent;
    border-radius: 6px;
    padding: 4px 8px;
    color: $muted_strong;
}
QToolButton:hover {
    background-color: $panel_alt;
    color: $text;
    border-color: $border;
}
QToolButton::menu-indicator {
    image: none;
}
QLineEdit, QSpinBox, QComboBox {
    background-color: $panel;
    border: 1px solid $border;
    border-radius: 7px;
    padding: 6px 9px;
    selection-background-color: $accent;
    selection-color: $accent_text;
    min-height: 20px;
}
QLineEdit:hover, QSpinBox:hover, QComboBox:hover {
    border-color: $border_strong;
}
QLineEdit:focus, QSpinBox:focus, QComboBox:focus {
    border-color: $accent;
}
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled {
    background-color: $bg_alt;
    color: $muted;
}
QLineEdit#SearchField {
    background-color: $panel;
    padding-left: 11px;
    min-width: 220px;
}
QSpinBox::up-button, QSpinBox::down-button {
    width: 16px;
    background-color: transparent;
    border: none;
}
QComboBox::drop-down {
    border: none;
    width: 22px;
}
QComboBox QAbstractItemView {
    background-color: $panel;
    border: 1px solid $border;
    selection-background-color: $accent_soft;
    selection-color: $text;
    outline: none;
    padding: 4px;
}
QCheckBox {
    color: $text;
    spacing: 7px;
}
QTableView, QTreeWidget {
    background-color: $panel;
    alternate-background-color: $panel_alt;
    border: 1px solid $border;
    border-radius: 8px;
    gridline-color: $border;
    selection-background-color: $selection;
    selection-color: $selection_text;
    outline: none;
}
QTableView::item, QTreeWidget::item {
    padding: 3px 6px;
    border: none;
}
QTableView::item:selected, QTreeWidget::item:selected {
    background-color: $selection;
    color: $selection_text;
}
QHeaderView::section {
    background-color: $header;
    color: $muted;
    border: none;
    border-bottom: 1px solid $border;
    border-right: 1px solid $border;
    padding: 6px 7px;
    font-size: 8.5pt;
    font-weight: 650;
}
QHeaderView::section:hover {
    background-color: $header_hover;
    color: $text;
}
QTableCornerButton::section {
    background-color: $header;
    border: none;
}
QTreeWidget {
    border: none;
    background-color: transparent;
    alternate-background-color: transparent;
}
QPlainTextEdit {
    background-color: $panel;
    border: 1px solid $border;
    border-radius: 8px;
    padding: 8px;
    selection-background-color: $accent;
    selection-color: $accent_text;
}
QPlainTextEdit#HexView {
    background-color: $mono_bg;
    font-family: "Cascadia Mono", "Consolas", "Courier New", monospace;
    font-size: 9pt;
    color: $muted_strong;
    border: 1px solid $border;
}
QSplitter::handle {
    background-color: transparent;
    width: 6px;
    height: 6px;
}
QSplitter::handle:hover {
    background-color: $accent_soft_strong;
}
QScrollBar:vertical {
    background: transparent;
    width: 11px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: $border_strong;
    min-height: 28px;
    border-radius: 4px;
}
QScrollBar::handle:vertical:hover {
    background: $muted;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: transparent;
    height: 0;
}
QScrollBar:horizontal {
    background: transparent;
    height: 11px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: $border_strong;
    min-width: 28px;
    border-radius: 4px;
}
QScrollBar::handle:horizontal:hover {
    background: $muted;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal,
QScrollBar::add-page:horizontal, QScrollBar::sub-page:horizontal {
    background: transparent;
    width: 0;
}
QProgressBar {
    background-color: $bg_alt;
    border: 1px solid $border;
    border-radius: 6px;
    text-align: center;
    color: $muted_strong;
    font-size: 8.5pt;
    min-height: 16px;
}
QProgressBar::chunk {
    background-color: $accent;
    border-radius: 5px;
}
QMenuBar {
    background-color: $header;
    color: $text;
    border-bottom: 1px solid $border;
    padding: 2px 6px;
}
QMenuBar::item {
    background: transparent;
    padding: 5px 10px;
    border-radius: 5px;
}
QMenuBar::item:selected {
    background-color: $panel_alt;
}
QMenu {
    background-color: $panel;
    border: 1px solid $border;
    border-radius: 8px;
    padding: 5px;
}
QMenu::item {
    padding: 7px 26px 7px 12px;
    border-radius: 5px;
}
QMenu::item:selected {
    background-color: $accent_soft;
    color: $text;
}
QMenu::item:disabled {
    color: $muted;
}
QMenu::separator {
    height: 1px;
    background-color: $border;
    margin: 5px 8px;
}
QStatusBar {
    background-color: $header;
    border-top: 1px solid $border;
    color: $muted;
    min-height: 24px;
}
QStatusBar::item {
    border: none;
}
QStatusBar QLabel {
    color: $muted;
    padding: 0 8px;
}
QToolTip {
    background-color: $panel;
    color: $text;
    border: 1px solid $border_strong;
    padding: 5px 8px;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollArea > QWidget > QWidget {
    background: transparent;
}
QListWidget, QTreeView, QListView {
    background-color: $panel;
    alternate-background-color: $panel_alt;
    border: 1px solid $border;
    border-radius: 8px;
    selection-background-color: $selection;
    selection-color: $selection_text;
    outline: none;
}
QGroupBox {
    border: 1px solid $border;
    border-radius: 9px;
    margin-top: 12px;
    padding: 12px 12px 8px 12px;
    font-weight: 600;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 5px;
    color: $muted;
}
"""
)


def build_stylesheet(theme: str) -> str:
    return _STYLESHEET.substitute(colors_for(theme).__dict__)


def chart_palette(theme: str) -> dict[str, str]:
    c = colors_for(theme)
    return {
        "figure": c.panel,
        "axes": c.panel,
        "text": c.text,
        "muted": c.muted,
        "grid": c.chart_grid,
        "accent": c.accent,
        "blue": c.blue,
        "purple": c.purple,
        "warning": c.warning,
        "success": c.success,
        "border": c.border,
    }


def apply_palette(app, theme: str) -> None:
    """Give native dialogs and menus a matching palette."""
    c = colors_for(theme)
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(c.bg))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(c.text))
    palette.setColor(QPalette.ColorRole.Base, QColor(c.panel))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(c.panel_alt))
    palette.setColor(QPalette.ColorRole.Text, QColor(c.text))
    palette.setColor(QPalette.ColorRole.Button, QColor(c.panel_alt))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(c.text))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(c.accent))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(c.accent_text))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(c.panel))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(c.text))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor(c.muted))
    palette.setColor(QPalette.ColorRole.Link, QColor(c.accent))
    app.setPalette(palette)


def _render_logo_pixmap(size: int) -> QPixmap:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

    s = float(size)
    margin = max(1.5, s * 0.04)
    rect = QRectF(margin, margin, s - 2 * margin, s - 2 * margin)
    radius = s * 0.24

    # Deep obsidian-slate gradient backdrop
    bg_grad = QLinearGradient(rect.topLeft(), rect.bottomRight())
    bg_grad.setColorAt(0.0, QColor("#0a1017"))
    bg_grad.setColorAt(0.55, QColor("#0f1924"))
    bg_grad.setColorAt(1.0, QColor("#132332"))

    # Subtle cyan-to-sky metallic rim
    rim_grad = QLinearGradient(rect.topLeft(), rect.bottomRight())
    rim_grad.setColorAt(0.0, QColor("#2dd4bf"))
    rim_grad.setColorAt(0.5, QColor("#22d3ee"))
    rim_grad.setColorAt(1.0, QColor("#38bdf8"))

    painter.setBrush(QBrush(bg_grad))
    painter.setPen(QPen(QBrush(rim_grad), max(1.25, s * 0.032)))
    painter.drawRoundedRect(rect, radius, radius)

    # Restrained radial glow behind the monogram
    glow = QRadialGradient(QPointF(s * 0.5, s * 0.5), s * 0.42)
    glow.setColorAt(0.0, QColor(45, 212, 191, 34))
    glow.setColorAt(1.0, QColor(45, 212, 191, 0))
    painter.setBrush(QBrush(glow))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.drawRoundedRect(rect, radius, radius)

    # Hairline inner orbit ring for futuristic depth
    orbit_inset = s * 0.16
    orbit_rect = QRectF(orbit_inset, orbit_inset, s - 2 * orbit_inset, s - 2 * orbit_inset)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.setPen(QPen(QColor(56, 189, 248, 38), max(0.8, s * 0.016)))
    painter.drawEllipse(orbit_rect)

    # Geometric "N" monogram
    left_x = s * 0.31
    right_x = s * 0.69
    top_y = s * 0.28
    bottom_y = s * 0.72

    n_path = QPainterPath()
    n_path.moveTo(left_x, bottom_y)
    n_path.lineTo(left_x, top_y)
    n_path.lineTo(right_x, bottom_y)
    n_path.lineTo(right_x, top_y)

    stroke_grad = QLinearGradient(QPointF(left_x, bottom_y), QPointF(right_x, top_y))
    stroke_grad.setColorAt(0.0, QColor("#2dd4bf"))
    stroke_grad.setColorAt(0.5, QColor("#22d3ee"))
    stroke_grad.setColorAt(1.0, QColor("#60a5fa"))

    n_pen = QPen(
        QBrush(stroke_grad),
        max(2.0, s * 0.085),
        Qt.PenStyle.SolidLine,
        Qt.PenCapStyle.RoundCap,
        Qt.PenJoinStyle.RoundJoin,
    )
    painter.setPen(n_pen)
    painter.drawPath(n_path)

    # Minimalist network-node accents at key vertices
    nodes = (
        QPointF(left_x, bottom_y),
        QPointF(s * 0.50, s * 0.50),
        QPointF(right_x, top_y),
    )
    halo_r = max(2.2, s * 0.072)
    core_r = max(1.2, s * 0.036)
    painter.setPen(Qt.PenStyle.NoPen)
    for pt in nodes:
        painter.setBrush(QColor(45, 212, 191, 95))
        painter.drawEllipse(pt, halo_r, halo_r)
        painter.setBrush(QColor("#e6fffb"))
        painter.drawEllipse(pt, core_r, core_r)

    painter.end()
    return pixmap


def make_app_icon(size: int = 64) -> QIcon:
    icon = QIcon()
    for target_size in sorted({size, 32, 64, 128}):
        icon.addPixmap(_render_logo_pixmap(target_size))
    return icon


def base_font() -> QFont:
    font = QFont("Segoe UI", 10)
    font.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
    return font

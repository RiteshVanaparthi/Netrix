"""Modal-looking loading overlay drawn above the page stack."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt, Signal
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from netrix.ui.widgets.common import ElidedLabel


class LoadingOverlay(QWidget):
    cancel_requested = Signal()

    def __init__(self, parent: QWidget) -> None:
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, False)
        self._dark = True
        self._filename = ""
        self.hide()
        if parent is not None:
            parent.installEventFilter(self)
            self.setGeometry(parent.rect())

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card = QFrame()
        card.setObjectName("LoadingCard")
        card.setFixedWidth(460)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(26, 24, 26, 22)
        card_layout.setSpacing(9)

        title = QLabel("Parsing capture")
        title.setObjectName("OverlayTitle")
        self._filename_label = ElidedLabel("")
        self._filename_label.setObjectName("Muted")
        self._progress = QProgressBar()
        self._progress.setRange(0, 100)
        self._progress.setValue(0)
        self._progress.setTextVisible(True)
        self._status = QLabel("Opening capture\u2026")
        self._status.setObjectName("Muted")
        self._status.setWordWrap(True)

        button_row = QHBoxLayout()
        button_row.addStretch(1)
        self._cancel_button = QPushButton("Cancel")
        self._cancel_button.clicked.connect(self.cancel_requested.emit)
        button_row.addWidget(self._cancel_button)

        card_layout.addWidget(title)
        card_layout.addWidget(self._filename_label)
        card_layout.addSpacing(5)
        card_layout.addWidget(self._progress)
        card_layout.addWidget(self._status)
        card_layout.addSpacing(4)
        card_layout.addLayout(button_row)
        layout.addWidget(card)

    def set_theme(self, theme: str) -> None:
        self._dark = theme != "light"
        self.update()

    def start(self, filename: str) -> None:
        self._filename = filename
        self._filename_label.setText(filename)
        self._status.setText("Opening capture\u2026")
        self._progress.setValue(0)
        self._progress.setFormat("%p%")
        self.setGeometry(self.parentWidget().rect())
        self.raise_()
        self.show()

    def set_progress(self, percent: int, message: str) -> None:
        clamped = max(0, min(100, percent))
        self._progress.setValue(clamped)
        self._progress.setFormat(f"{clamped}%")
        self._status.setText(message)

    def finish(self) -> None:
        self.hide()

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802
        if event.type() == QEvent.Type.Resize and watched is self.parentWidget():
            self.setGeometry(self.parentWidget().rect())
        return super().eventFilter(watched, event)

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        painter.fillRect(
            self.rect(),
            QColor(8, 12, 17, 178) if self._dark else QColor(238, 242, 246, 190),
        )
        painter.end()

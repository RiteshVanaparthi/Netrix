"""Reusable visual building blocks."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QFontMetrics, QPainter
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)


class ElidedLabel(QLabel):
    """A label that elides long text instead of widening the window."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._full_text = text
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setText(text)

    def setText(self, text: str) -> None:  # noqa: N802 - Qt naming
        self._full_text = text
        self.setToolTip(text)
        self.update()

    def full_text(self) -> str:
        return self._full_text

    def paintEvent(self, event) -> None:  # noqa: N802 - Qt naming
        painter = QPainter(self)
        metrics = QFontMetrics(self.font())
        elided = metrics.elidedText(
            self._full_text, Qt.TextElideMode.ElideMiddle, max(0, self.width() - 2)
        )
        painter.setPen(self.palette().color(self.foregroundRole()))
        painter.drawText(
            self.rect(),
            int(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft),
            elided,
        )
        painter.end()


class StatCard(QFrame):
    def __init__(
        self,
        caption: str,
        value: str = "\u2014",
        *,
        tooltip: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("StatCard")
        self.setMinimumWidth(120)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 11)
        layout.setSpacing(2)
        self._caption = QLabel(caption.upper())
        self._caption.setObjectName("CardCaption")
        self._value = QLabel(value)
        self._value.setObjectName("StatValue")
        self._value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self._caption)
        layout.addWidget(self._value)
        if tooltip:
            self.setToolTip(tooltip)
            self._caption.setToolTip(tooltip)
            self._value.setToolTip(tooltip)

    def set_value(self, value: str) -> None:
        self._value.setText(value)

    def set_caption(self, caption: str) -> None:
        self._caption.setText(caption.upper())


class EmptyState(QFrame):
    def __init__(
        self,
        title: str,
        message: str,
        *,
        action: QPushButton | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("EmptyPanel")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(7)
        layout.addStretch(1)
        glyph = QLabel("\u25cc")
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        glyph.setStyleSheet("font-size: 30pt; color: #2dd4bf;")
        self._title_label = QLabel(title)
        self._title_label.setObjectName("EmptyTitle")
        self._title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._message_label = QLabel(message)
        self._message_label.setObjectName("EmptyText")
        self._message_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._message_label.setWordWrap(True)
        self._action = action
        layout.addWidget(glyph)
        layout.addWidget(self._title_label)
        layout.addWidget(self._message_label)
        if action is not None:
            row = QHBoxLayout()
            row.addStretch(1)
            row.addWidget(action)
            row.addStretch(1)
            layout.addSpacing(6)
            layout.addLayout(row)
        layout.addStretch(1)

    def set_message(self, message: str) -> None:
        self._message_label.setText(message)

    def set_title(self, title: str) -> None:
        self._title_label.setText(title)

    def set_action_visible(self, visible: bool) -> None:
        if self._action is not None:
            self._action.setVisible(visible)


class PageHeading(QWidget):
    """Consistent page title block with optional actions on the right."""

    def __init__(
        self,
        title: str,
        subtitle: str = "",
        *,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(3)
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("PageTitle")
        row.addWidget(self.title_label)
        self.badge = QLabel("")
        self.badge.setObjectName("Badge")
        self.badge.hide()
        row.addWidget(self.badge)
        row.addStretch(1)
        self.actions = QHBoxLayout()
        self.actions.setContentsMargins(0, 0, 0, 0)
        self.actions.setSpacing(7)
        row.addLayout(self.actions)
        outer.addLayout(row)
        self.subtitle_label = QLabel(subtitle)
        self.subtitle_label.setObjectName("PageSubtitle")
        self.subtitle_label.setWordWrap(True)
        outer.addWidget(self.subtitle_label)
        if not subtitle:
            self.subtitle_label.hide()

    def set_subtitle(self, text: str) -> None:
        self.subtitle_label.setText(text)
        self.subtitle_label.setVisible(bool(text))

    def set_badge(self, text: str) -> None:
        self.badge.setText(text)
        self.badge.setVisible(bool(text))


def divider() -> QFrame:
    line = QFrame()
    line.setObjectName("Divider")
    line.setFrameShape(QFrame.Shape.HLine)
    return line


def card_frame(*, object_name: str = "Card") -> QFrame:
    frame = QFrame()
    frame.setObjectName(object_name)
    return frame

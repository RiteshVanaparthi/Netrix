"""Dialog for inspecting a reconstructed Follow TCP Stream."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from netrix.core.ai_assistant import explain_tcp_stream
from netrix.core.formatting import format_bytes
from netrix.core.tcp_stream import TcpStream


class TcpStreamDialog(QDialog):
    """Displays a reconstructed TCP stream with direction/encoding toggles."""

    filter_to_stream_requested = Signal(object)  # tuple[int, ...]

    def __init__(self, stream: TcpStream, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._stream = stream
        self.setWindowTitle(
            f"Follow TCP Stream \u2014 {stream.client_endpoint} \u2194 {stream.server_endpoint}"
        )
        self.resize(860, 620)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(16, 14, 16, 14)
        outer.setSpacing(10)

        header = QLabel(
            f"{stream.client_endpoint} \u2194 {stream.server_endpoint}  \u00b7  "
            f"{stream.total_packets} packets  \u00b7  "
            f"C\u2192S {format_bytes(stream.client_bytes)}  \u00b7  "
            f"S\u2192C {format_bytes(stream.server_bytes)}  \u00b7  "
            f"{stream.retransmission_count} retrans  \u00b7  "
            f"{stream.out_of_order_count} out-of-order"
        )
        header.setObjectName("CardTitle")
        header.setWordWrap(True)
        outer.addWidget(header)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        controls.addWidget(QLabel("Direction:"))
        self._direction = QComboBox()
        self._direction.addItem("Entire conversation", "both")
        self._direction.addItem(f"Client \u2192 Server ({stream.client_endpoint})", "client")
        self._direction.addItem(f"Server \u2192 Client ({stream.server_endpoint})", "server")
        self._direction.currentIndexChanged.connect(self._refresh)
        controls.addWidget(self._direction)

        controls.addWidget(QLabel("Format:"))
        self._mode = QComboBox()
        self._mode.addItem("ASCII", "ascii")
        self._mode.addItem("UTF-8", "utf-8")
        self._mode.addItem("Hex dump", "hex")
        self._mode.currentIndexChanged.connect(self._refresh)
        controls.addWidget(self._mode)

        self._include_retrans = QCheckBox("Include retransmissions")
        self._include_retrans.toggled.connect(self._refresh)
        controls.addWidget(self._include_retrans)
        controls.addStretch(1)

        explain_btn = QPushButton("Explain Connection")
        explain_btn.setObjectName("SecondaryButton")
        explain_btn.clicked.connect(self._show_explanation)
        controls.addWidget(explain_btn)

        filter_btn = QPushButton("Filter Packets to Stream")
        filter_btn.clicked.connect(
            lambda: self.filter_to_stream_requested.emit(stream.packet_numbers)
        )
        controls.addWidget(filter_btn)
        outer.addLayout(controls)

        self._text = QPlainTextEdit()
        self._text.setReadOnly(True)
        mono = QFont("Cascadia Mono", 9)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self._text.setFont(mono)
        outer.addWidget(self._text, 1)

        self._ai_box = QPlainTextEdit()
        self._ai_box.setReadOnly(True)
        self._ai_box.setMaximumHeight(150)
        self._ai_box.hide()
        outer.addWidget(self._ai_box)

        close_row = QHBoxLayout()
        close_row.addStretch(1)
        close_btn = QPushButton("Close")
        close_btn.setObjectName("GhostButton")
        close_btn.clicked.connect(self.accept)
        close_row.addWidget(close_btn)
        outer.addLayout(close_row)

        self._refresh()

    def _refresh(self) -> None:
        self._text.setPlainText(
            self._stream.render_text(
                mode=self._mode.currentData(),
                direction_filter=self._direction.currentData(),
                include_retransmissions=self._include_retrans.isChecked(),
            )
        )

    def _show_explanation(self) -> None:
        self._ai_box.setPlainText(explain_tcp_stream(self._stream))
        self._ai_box.show()

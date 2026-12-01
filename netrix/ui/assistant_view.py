"""Privacy-conscious Netrix AI Assistant view."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from netrix.core.ai_assistant import (
    DEFAULT_OLLAMA_ENDPOINT,
    DEFAULT_OPENAI_ENDPOINT,
    AiProviderConfig,
    answer_question,
    natural_language_to_filter,
)
from netrix.core.packet_record import PacketRecord
from netrix.core.tcp_stream import TcpStream
from netrix.ui.widgets.common import ElidedLabel


class AssistantView(QWidget):
    """Local-first AI investigation assistant with NL-to-filter and summaries."""

    apply_display_filter_requested = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("PageRoot")
        self._records: list[PacketRecord] = []
        self._capture_name = "Capture"
        self._selected_stream: TcpStream | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 14)
        outer.setSpacing(10)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setContentsMargins(0, 0, 0, 0)
        title_box.setSpacing(1)
        title = QLabel("Netrix AI Assistant")
        title.setObjectName("PageTitle")
        subtitle = ElidedLabel(
            "Privacy-first assistant: runs locally offline by default. Opt-in external AI sends your question + redacted metadata summaries."
        )
        subtitle.setObjectName("Muted")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box, 1)
        outer.addLayout(header)

        # Provider settings (optional opt-in)
        cfg_card = QFrame()
        cfg_card.setObjectName("Banner")
        cfg_outer = QVBoxLayout(cfg_card)
        cfg_outer.setContentsMargins(10, 8, 10, 8)
        cfg_outer.setSpacing(6)
        cfg_layout = QHBoxLayout()
        cfg_layout.setSpacing(8)
        cfg_layout.addWidget(QLabel("Mode:"))
        self._mode_combo = QComboBox()
        self._mode_combo.addItem("Local Offline Engine (Private)", "local")
        self._mode_combo.addItem("Local Ollama", "ollama")
        self._mode_combo.addItem("External OpenAI-compatible (Opt-in)", "openai_compatible")
        self._mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        cfg_layout.addWidget(self._mode_combo)
        self._model_edit = QLineEdit("llama3.2")
        self._model_edit.setMaximumWidth(150)
        self._model_edit.setPlaceholderText("Model name")
        cfg_layout.addWidget(self._model_edit)
        self._opt_in = QCheckBox("Allow sending question + redacted summary")
        cfg_layout.addWidget(self._opt_in)
        cfg_layout.addStretch(1)
        cfg_outer.addLayout(cfg_layout)

        conn_layout = QHBoxLayout()
        conn_layout.setSpacing(8)
        conn_layout.addWidget(QLabel("Endpoint:"))
        self._endpoint_edit = QLineEdit()
        self._endpoint_edit.setPlaceholderText(DEFAULT_OLLAMA_ENDPOINT)
        conn_layout.addWidget(self._endpoint_edit, 2)
        conn_layout.addWidget(QLabel("API Key:"))
        self._api_key_edit = QLineEdit()
        self._api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._api_key_edit.setPlaceholderText("Optional for Ollama; required for OpenAI")
        conn_layout.addWidget(self._api_key_edit, 1)
        cfg_outer.addLayout(conn_layout)
        outer.addWidget(cfg_card)
        self._on_mode_changed()

        # Quick prompts
        quick_row = QHBoxLayout()
        quick_row.setSpacing(6)
        for label, prompt in (
            ("Summarize Capture", "Summarize this capture"),
            ("Summarize DNS", "Summarize DNS activity"),
            ("Anomaly Report", "Generate an anomaly investigation report"),
            ("Explain Selected TCP", "Explain what happened in this TCP connection and why it reset"),
        ):
            btn = QPushButton(label)
            btn.setObjectName("SecondaryButton")
            btn.clicked.connect(lambda _=False, p=prompt: self._ask(p))
            quick_row.addWidget(btn)
        quick_row.addStretch(1)
        outer.addLayout(quick_row)

        # NL-to-filter bar
        nl_row = QHBoxLayout()
        nl_row.setSpacing(8)
        self._nl_input = QLineEdit()
        self._nl_input.setPlaceholderText(
            "Natural language to filter: e.g. 'show failed dns queries' or 'tcp traffic to port 443 from 192.168.1.10'"
        )
        self._nl_input.returnPressed.connect(self._convert_nl_filter)
        nl_btn = QPushButton("Convert & Apply Filter")
        nl_btn.clicked.connect(self._convert_nl_filter)
        nl_row.addWidget(self._nl_input, 1)
        nl_row.addWidget(nl_btn)
        outer.addLayout(nl_row)

        # Conversation output
        self._output = QPlainTextEdit()
        self._output.setReadOnly(True)
        self._output.setPlaceholderText(
            "Ask a question about the loaded capture or click a quick action above."
        )
        outer.addWidget(self._output, 1)

        # Question input
        ask_row = QHBoxLayout()
        ask_row.setSpacing(8)
        self._question = QLineEdit()
        self._question.setPlaceholderText("Ask Netrix AI Assistant about this capture…")
        self._question.returnPressed.connect(self._ask_from_input)
        ask_btn = QPushButton("Ask")
        ask_btn.clicked.connect(self._ask_from_input)
        ask_row.addWidget(self._question, 1)
        ask_row.addWidget(ask_btn)
        outer.addLayout(ask_row)

    def set_context(
        self,
        records: list[PacketRecord],
        *,
        capture_name: str = "Capture",
        selected_stream: TcpStream | None = None,
    ) -> None:
        self._records = records
        self._capture_name = capture_name
        self._selected_stream = selected_stream

    def _on_mode_changed(self) -> None:
        mode = self._mode_combo.currentData()
        is_local = mode == "local"
        self._endpoint_edit.setEnabled(not is_local)
        self._model_edit.setEnabled(not is_local)
        self._api_key_edit.setEnabled(mode == "openai_compatible")
        self._opt_in.setEnabled(mode == "openai_compatible")
        if mode == "openai_compatible":
            self._endpoint_edit.setPlaceholderText(DEFAULT_OPENAI_ENDPOINT)
            if not self._endpoint_edit.text().strip() or self._endpoint_edit.text().strip() == DEFAULT_OLLAMA_ENDPOINT:
                self._endpoint_edit.setText(DEFAULT_OPENAI_ENDPOINT)
            if self._model_edit.text().strip() == "llama3.2":
                self._model_edit.setText("gpt-4o-mini")
        elif mode == "ollama":
            self._endpoint_edit.setPlaceholderText(DEFAULT_OLLAMA_ENDPOINT)
            if not self._endpoint_edit.text().strip() or self._endpoint_edit.text().strip() == DEFAULT_OPENAI_ENDPOINT:
                self._endpoint_edit.setText(DEFAULT_OLLAMA_ENDPOINT)
            if self._model_edit.text().strip() == "gpt-4o-mini":
                self._model_edit.setText("llama3.2")

    def _provider_config(self) -> AiProviderConfig:
        return AiProviderConfig(
            mode=self._mode_combo.currentData(),
            endpoint=self._endpoint_edit.text().strip(),
            model=self._model_edit.text().strip() or "llama3.2",
            api_key=self._api_key_edit.text().strip(),
            allow_external=self._opt_in.isChecked(),
        )

    def _convert_nl_filter(self) -> None:
        query = self._nl_input.text().strip()
        if not query:
            return
        expr, explanation = natural_language_to_filter(query)
        self._output.appendPlainText(f"> NL Filter: {query}\n{explanation}\n")
        if expr:
            self.apply_display_filter_requested.emit(expr)

    def _ask_from_input(self) -> None:
        q = self._question.text().strip()
        if not q:
            return
        self._question.clear()
        self._ask(q)

    def _ask(self, question: str) -> None:
        response = answer_question(
            question,
            self._records,
            capture_name=self._capture_name,
            selected_stream=self._selected_stream,
            provider=self._provider_config(),
        )
        self._output.appendPlainText(f"> {question}\n{response}\n")

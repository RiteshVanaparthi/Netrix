"""Headless GUI smoke test: load a capture, visit every page, exercise filters.

Usage (PowerShell):
    $env:QT_QPA_PLATFORM='offscreen'
    python scripts/gui_smoke.py samples/netrix-demo.pcap --output build/gui-smoke

The script writes PNG screenshots of each page and exits non-zero on failure.
"""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from PySide6.QtCore import QEventLoop, Qt, QTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from netrix.app.controller import CaptureController  # noqa: E402
from netrix.core.filters import PacketFilter  # noqa: E402
from netrix.data.settings_repository import SettingsRepository  # noqa: E402
from netrix.ui.main_window import (  # noqa: E402
    ABOUT,
    ANALYTICS,
    ASSISTANT,
    COMPARE,
    CONVERSATIONS,
    DIAGNOSTICS,
    HOME,
    LIVE,
    PACKETS,
    TOPOLOGY,
    MainWindow,
)


def _wait(milliseconds: int) -> None:
    loop = QEventLoop()
    QTimer.singleShot(milliseconds, loop.quit)
    loop.exec()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", nargs="?", default="samples/netrix-demo.pcap")
    parser.add_argument(
        "--output",
        default=str(Path(tempfile.gettempdir()) / "netrix-gui-smoke"),
    )
    arguments = parser.parse_args(argv)

    capture = Path(arguments.capture)
    if not capture.is_file():
        print(f"SMOKE FAILED: capture not found: {capture}", file=sys.stderr)
        return 2

    output = Path(arguments.output)
    output.mkdir(parents=True, exist_ok=True)

    app = QApplication(sys.argv[:1])
    app.setStyle("Fusion")
    repository = SettingsRepository(output / "smoke-settings.sqlite3")
    controller = CaptureController(repository)
    window = MainWindow(controller, smoke_mode=True)
    window.resize(1440, 920)
    if os.environ.get("NETRIX_SMOKE_HIDDEN") == "1":
        # Keeps the window off-screen while still letting Qt lay it out.
        window.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen, True)
    window.show()

    loop = QEventLoop()
    result = {"loaded": False, "failed": None}

    def on_loaded(session) -> None:  # noqa: ANN001
        result["loaded"] = True
        result["packets"] = session.packet_count
        QTimer.singleShot(150, loop.quit)

    def on_failed(message: str) -> None:
        result["failed"] = message
        loop.quit()

    controller.capture_loaded.connect(on_loaded)
    controller.loading_failed.connect(on_failed)
    QTimer.singleShot(20_000, loop.quit)
    window.open_capture_path(capture)
    loop.exec()

    if result["failed"]:
        print(f"SMOKE FAILED: {result['failed']}", file=sys.stderr)
        return 2
    if not result["loaded"]:
        print("SMOKE FAILED: capture did not load before the timeout", file=sys.stderr)
        return 2

    pages = (
        ("home", HOME),
        ("packets", PACKETS),
        ("conversations", CONVERSATIONS),
        ("analytics", ANALYTICS),
        ("topology", TOPOLOGY),
        ("diagnostics", DIAGNOSTICS),
        ("compare", COMPARE),
        ("live", LIVE),
        ("assistant", ASSISTANT),
        ("about", ABOUT),
    )
    for name, page in pages:
        window._navigate(page)
        _wait(450 if page in (ANALYTICS, TOPOLOGY) else 120)
        screenshot = output / f"{name}.png"
        if not window.grab().save(str(screenshot)):
            print(f"SMOKE FAILED: could not save {screenshot}", file=sys.stderr)
            return 2

    # Filter through the controller, then select a conversation.
    controller.set_filter(PacketFilter(protocol="TCP"))
    _wait(120)
    if len(controller.filtered_indices) >= len(controller.session.records):
        print("SMOKE FAILED: protocol filter did not reduce the packet list", file=sys.stderr)
        return 2
    window._navigate(PACKETS)
    _wait(120)
    window.grab().save(str(output / "packets-filtered.png"))

    conversations = controller.conversations
    if conversations:
        controller.select_conversation(conversations[0])
        _wait(120)
        window._navigate(PACKETS)
        _wait(120)
        window.grab().save(str(output / "packets-conversation.png"))

    controller.clear_filters()
    controller.set_filter(PacketFilter(expression="tcp.port == 80"))
    _wait(120)
    if not controller.filtered_indices:
        print("SMOKE FAILED: display filter expression matched no packets", file=sys.stderr)
        return 2
    controller.clear_filters()
    window._toggle_theme()
    _wait(250)
    window._navigate(ANALYTICS)
    _wait(450)
    window.grab().save(str(output / "analytics-light.png"))
    window._toggle_theme()

    window.close()
    repository.close()
    print(f"GUI SMOKE OK: {result['packets']} packets, screenshots in {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

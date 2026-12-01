"""Qt application bootstrap and command-line entry point."""

from __future__ import annotations

import argparse
import logging
import sys
import tempfile
import traceback
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from netrix.app.config import APP_NAME, ORGANIZATION_NAME, VERSION
from netrix.app.controller import CaptureController
from netrix.core.filters import PacketFilter
from netrix.data.settings_repository import SettingsRepository
from netrix.ui.main_window import ANALYTICS, CONVERSATIONS, PACKETS, MainWindow
from netrix.ui.theme import base_font


def _parse_arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="netrix",
        description="Netrix \u2014 offline PCAP/PCAPNG capture analyzer.",
    )
    parser.add_argument("capture", nargs="?", help="Optional capture file to open at startup.")
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help=(
            "Run automated UI, chart, filter and export checks, then exit. "
            "Pass a capture for the full check."
        ),
    )
    parser.add_argument("--version", action="version", version=f"Netrix {VERSION}")
    return parser.parse_args(argv)


def _smoke_print(message: str, *, error: bool = False) -> None:
    """Write smoke-test output even when a windowed build has no console."""
    stream = sys.stderr if error else sys.stdout
    if stream is None:
        return
    try:
        print(message, file=stream, flush=True)
    except Exception:
        pass


def _run_smoke_checks(
    window: MainWindow,
    controller: CaptureController,
    app: QApplication,
) -> None:
    """Exercise the bundled UI, charts, filtering and exports, then exit.

    This runs only with ``--smoke-test``. Exit code 0 means every check passed.
    """
    try:
        session = controller.session
        if session is None:
            raise RuntimeError("the capture session is missing")
        if session.packet_count == 0:
            raise RuntimeError("the capture contains no packets")

        window._navigate(ANALYTICS)  # noqa: SLF001 - packaging self-check
        window.analytics_view._refresh_now()  # noqa: SLF001
        analytics = controller.analytics
        if analytics.packet_count != session.packet_count:
            raise RuntimeError(
                f"analytics counted {analytics.packet_count} of "
                f"{session.packet_count} packets"
            )
        if window.analytics_view.protocol_chart._figure.axes == []:  # noqa: SLF001
            raise RuntimeError("the protocol chart did not render")

        window._navigate(CONVERSATIONS)  # noqa: SLF001
        if not controller.conversations:
            raise RuntimeError("conversation grouping returned no rows")
        if sum(c.total_packets for c in controller.conversations) != session.packet_count:
            raise RuntimeError("conversation packet totals do not match the capture")

        sample_protocol = session.records[0].protocol
        controller.set_filter(PacketFilter(protocol=sample_protocol))
        filtered = len(controller.filtered_indices)
        if not 0 < filtered <= session.packet_count:
            raise RuntimeError("the protocol filter produced an invalid row count")
        controller.clear_filters()
        if len(controller.filtered_indices) != session.packet_count:
            raise RuntimeError("clearing filters did not restore every packet")

        with tempfile.TemporaryDirectory(prefix="netrix-smoke-") as folder:
            target = Path(folder)
            controller.export_packets_csv(target / "packets.csv")
            controller.export_conversations_csv(target / "conversations.csv")
            controller.export_session_json(target / "session.json")
            for name in ("packets.csv", "conversations.csv", "session.json"):
                path = target / name
                if not path.is_file() or path.stat().st_size == 0:
                    raise RuntimeError(f"export {name} was not written")

        window._navigate(PACKETS)  # noqa: SLF001
    except Exception as exc:  # pragma: no cover - exercised by the built exe
        _smoke_print(f"SMOKE FAILED: {exc}", error=True)
        if sys.stderr is not None:
            traceback.print_exc()
        app.exit(2)
        return

    _smoke_print(
        f"SMOKE OK: loaded {session.packet_count:,} packets, rendered analytics, "
        f"filtered and exported"
    )
    app.exit(0)


def _set_windows_app_id() -> None:
    if sys.platform != "win32":
        return
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(  # type: ignore[attr-defined]
            "Netrix.PacketAnalyzer.1"
        )
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    arguments = _parse_arguments(list(sys.argv[1:] if argv is None else argv))
    logging.basicConfig(
        level=logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    _set_windows_app_id()

    app = QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setOrganizationName(ORGANIZATION_NAME)
    app.setApplicationVersion(VERSION)
    app.setStyle("Fusion")
    app.setFont(base_font())

    repository = SettingsRepository()
    controller = CaptureController(repository)
    window = MainWindow(controller, smoke_mode=arguments.smoke_test)
    app.aboutToQuit.connect(controller.shutdown)
    window.show()
    if arguments.capture:
        QTimer.singleShot(0, lambda: window.open_capture_path(arguments.capture))

    if arguments.smoke_test:
        if arguments.capture:

            def _smoke_succeeded(_session) -> None:
                QTimer.singleShot(
                    50,
                    lambda: _run_smoke_checks(window, controller, app),
                )

            def _smoke_failed(message: str) -> None:
                _smoke_print(f"SMOKE FAILED: {message}", error=True)
                app.exit(2)

            controller.capture_loaded.connect(_smoke_succeeded)
            controller.loading_failed.connect(_smoke_failed)
            QTimer.singleShot(
                30_000,
                lambda: _smoke_failed("timed out waiting for the capture to load"),
            )
        else:
            QTimer.singleShot(900, app.quit)

    return app.exec()

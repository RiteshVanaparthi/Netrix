"""Qt worker thread for background capture parsing."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QObject, QThread, Signal

from netrix.core.packet_parser import CaptureCancelled, CaptureError, read_capture


class CaptureWorker(QThread):
    """Parse one capture off the UI thread and report through signals."""

    progress = Signal(int, str)
    succeeded = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(
        self,
        path: str | Path,
        *,
        max_packets: int | None = None,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self._path = Path(path)
        self._max_packets = max_packets
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def _is_cancelled(self) -> bool:
        return self._cancelled

    def run(self) -> None:  # noqa: D401 - Qt entry point
        try:
            session = read_capture(
                self._path,
                progress=self.progress.emit,
                is_cancelled=self._is_cancelled,
                max_packets=self._max_packets,
            )
        except CaptureCancelled:
            self.cancelled.emit()
        except CaptureError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:  # pragma: no cover - defensive boundary
            # Do not include packet contents or a raw traceback in the UI.
            self.failed.emit(
                "An unexpected error occurred while parsing the capture "
                f"({type(exc).__name__})."
            )
        else:
            self.succeeded.emit(session)

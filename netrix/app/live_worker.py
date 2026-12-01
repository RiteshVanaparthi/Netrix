"""Background live-capture worker using Scapy AsyncSniffer when available."""

from __future__ import annotations

import time

from PySide6.QtCore import QThread, Signal
from scapy.sendrecv import AsyncSniffer

from netrix.core.packet_parser import PacketParser
from netrix.core.packet_record import PacketRecord


class LiveCaptureWorker(QThread):
    """Captures live packets on a selected interface and emits PacketRecord batches."""

    packets_captured = Signal(list)  # list[PacketRecord]
    capture_error = Signal(str)
    capture_stopped = Signal()

    def __init__(
        self,
        interface: str,
        *,
        bpf_filter: str = "",
        max_packets: int = 50_000,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._interface = interface
        self._bpf_filter = bpf_filter.strip()
        self._max_packets = max_packets
        self._stop_requested = False
        self._packet_number = 0
        self._parser = PacketParser()
        self._buffer: list[PacketRecord] = []

    def stop(self) -> None:
        self._stop_requested = True

    def run(self) -> None:
        sniffer: AsyncSniffer | None = None
        try:
            def _on_packet(pkt) -> None:
                if self._stop_requested or self._packet_number >= self._max_packets:
                    return
                self._packet_number += 1
                try:
                    record = self._parser.parse_packet(
                        pkt, number=self._packet_number, link_type=1
                    )
                except Exception:
                    return
                self._buffer.append(record)

            kwargs: dict[str, object] = {
                "iface": self._interface,
                "prn": _on_packet,
                "store": False,
            }
            if self._bpf_filter:
                kwargs["filter"] = self._bpf_filter

            sniffer = AsyncSniffer(**kwargs)
            sniffer.start()
            while not self._stop_requested and self._packet_number < self._max_packets:
                time.sleep(0.25)
                if self._buffer:
                    batch = list(self._buffer)
                    self._buffer.clear()
                    self.packets_captured.emit(batch)
            if self._buffer:
                batch = list(self._buffer)
                self._buffer.clear()
                self.packets_captured.emit(batch)
        except Exception as exc:
            self.capture_error.emit(f"Live capture failed: {exc}")
        finally:
            if sniffer is not None:
                try:
                    if getattr(sniffer, "running", False):
                        sniffer.stop()
                except Exception:
                    pass
            self.capture_stopped.emit()

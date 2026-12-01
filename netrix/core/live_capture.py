"""Live network interface discovery, capture availability, and alert rules."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path
import shutil
import struct
import tempfile

from scapy.config import conf

from netrix.core.packet_record import PacketRecord


@dataclass(frozen=True, slots=True)
class NetworkInterface:
    name: str
    description: str
    addresses: tuple[str, ...] = ()
    is_valid: bool = True

    @property
    def display_label(self) -> str:
        addr_part = f" ({', '.join(self.addresses[:2])})" if self.addresses else ""
        if self.description and self.description != self.name:
            return f"{self.description}{addr_part}"
        return f"{self.name}{addr_part}"


@dataclass(frozen=True, slots=True)
class LiveAlertRule:
    """Configurable alert condition evaluated on live traffic."""

    name: str
    protocol: str | None = None
    port: int | None = None
    min_packets_per_sec: float | None = None
    min_bytes_per_sec: float | None = None


@dataclass(frozen=True, slots=True)
class LiveAlert:
    rule_name: str
    message: str
    timestamp: float


@dataclass(slots=True)
class LiveCaptureStats:
    packet_count: int = 0
    total_bytes: int = 0
    packets_per_sec: float = 0.0
    bytes_per_sec: float = 0.0
    protocol_counts: dict[str, int] = field(default_factory=dict)


def live_capture_availability() -> tuple[bool, str]:
    """Return ``(available, reason)`` for live packet capture on this host."""
    try:
        use_pcap = bool(getattr(conf, "use_pcap", False))
        use_npcap = bool(getattr(conf, "use_npcap", False))
        if not (use_pcap or use_npcap):
            # Scapy on Windows without Npcap sets both to False.
            return (
                False,
                "No libpcap/Npcap capture driver detected. Install Npcap "
                "(with WinPcap API-compatible mode) and run with capture "
                "permissions to enable live monitoring.",
            )
        ifaces = list_network_interfaces()
        if not ifaces:
            return (
                False,
                "Capture driver is present, but no active network interfaces were found.",
            )
        return True, f"{len(ifaces)} interface(s) available for live capture."
    except Exception as exc:
        return False, f"Live capture unavailable: {exc}"


def list_network_interfaces() -> list[NetworkInterface]:
    """List network interfaces known to Scapy without raising on missing drivers."""
    interfaces: list[NetworkInterface] = []
    try:
        iface_map = getattr(conf, "ifaces", None)
        if iface_map is None:
            return []
        for iface in iface_map.values():
            name = str(getattr(iface, "name", "") or "").strip()
            if not name:
                continue
            desc = str(getattr(iface, "description", "") or name).strip()
            ips: list[str] = []
            ip4 = getattr(iface, "ip", None)
            if ip4:
                ips.append(str(ip4))
            ip6 = getattr(iface, "ip6", None)
            if ip6:
                ips.append(str(ip6))
            interfaces.append(
                NetworkInterface(
                    name=name,
                    description=desc,
                    addresses=tuple(ips),
                    is_valid=bool(getattr(iface, "is_valid", lambda: True)()),
                )
            )
    except Exception:
        return []
    interfaces.sort(key=lambda i: (0 if i.addresses else 1, i.display_label.casefold()))
    return interfaces


def evaluate_live_alerts(
    records: list[PacketRecord],
    *,
    window_seconds: float,
    rules: list[LiveAlertRule],
    now_ts: float,
) -> list[LiveAlert]:
    """Evaluate alert rules over a recent batch of live ``PacketRecord``s."""
    if not records or not rules:
        return []
    alerts: list[LiveAlert] = []
    duration = max(window_seconds, 0.1)
    pps = len(records) / duration
    bps = sum(r.length for r in records) / duration
    proto_counts = Counter(r.protocol for r in records)

    for rule in rules:
        if rule.protocol and proto_counts.get(rule.protocol, 0) == 0:
            continue
        if rule.port is not None:
            if not any(
                r.source_port == rule.port or r.destination_port == rule.port
                for r in records
            ):
                continue
        if rule.min_packets_per_sec is not None and pps < rule.min_packets_per_sec:
            continue
        if rule.min_bytes_per_sec is not None and bps < rule.min_bytes_per_sec:
            continue
        alerts.append(
            LiveAlert(
                rule_name=rule.name,
                message=f"Rule '{rule.name}' triggered ({pps:.1f} pkt/s, {bps:.0f} B/s)",
                timestamp=now_ts,
            )
        )
    return alerts


def infer_packet_link_type(packet) -> int:
    """Infer the libpcap link-layer type from a Scapy packet's outer layer."""
    try:
        layer_cls = type(packet)
        l2num = getattr(conf.l2types, "layer2num", {})
        if layer_cls in l2num:
            return int(l2num[layer_cls])
        name = layer_cls.__name__
        known = {
            "Loopback": 0,
            "Ether": 1,
            "IP": 101,
            "IPv6": 101,
            "Dot11": 105,
            "CookedLinux": 113,
            "RadioTap": 127,
            "CookedLinuxV2": 276,
        }
        if name in known:
            return known[name]
    except Exception:
        pass
    return 1


class LiveCaptureBuffer:
    """Bounded in-memory preview paired with incremental temporary PCAP storage.

    Keeps RAM usage capped at ``max_retained`` recent PacketRecords while
    spooling every captured packet to a temporary ``.pcap`` file so long-running
    captures can still be saved in full.
    """

    def __init__(self, *, max_retained: int = 5_000, link_type: int | None = None) -> None:
        self.max_retained = max(100, int(max_retained))
        self.link_type: int | None = link_type
        self._header_written = False
        self._recent: deque[PacketRecord] = deque(maxlen=self.max_retained)
        self.total_packets = 0
        self.total_bytes = 0
        self._tmp = tempfile.NamedTemporaryFile(
            prefix="netrix-live-", suffix=".pcap", delete=False
        )
        self._temp_path = Path(self._tmp.name)
        if link_type is not None:
            self._write_header(link_type)
        self._closed = False

    def _write_header(self, link_type: int) -> None:
        if self._header_written:
            return
        self.link_type = link_type
        self._tmp.write(
            struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type)
        )
        self._tmp.flush()
        self._header_written = True

    @property
    def retained_records(self) -> list[PacketRecord]:
        return list(self._recent)

    @property
    def temp_path(self) -> Path:
        return self._temp_path

    def append_batch(self, records: list[PacketRecord]) -> None:
        if self._closed or not records:
            return
        if not self._header_written:
            self._write_header(records[0].link_type)
        for rec in records:
            self._recent.append(rec)
            self.total_packets += 1
            self.total_bytes += rec.length
            ts = rec.timestamp if rec.timestamp is not None and rec.timestamp >= 0 else 0.0
            ts_sec = int(ts)
            ts_usec = int(round((ts - ts_sec) * 1_000_000))
            if ts_usec >= 1_000_000:
                ts_sec += 1
                ts_usec -= 1_000_000
            payload = rec.raw_bytes
            incl_len = len(payload)
            orig_len = max(rec.length, incl_len)
            self._tmp.write(struct.pack("<IIII", ts_sec, ts_usec, incl_len, orig_len))
            self._tmp.write(payload)
        self._tmp.flush()

    def save_to(self, destination: str | Path) -> Path:
        if not self._closed:
            if not self._header_written:
                self._write_header(1)
            self._tmp.flush()
        dest = Path(destination)
        shutil.copyfile(self._temp_path, dest)
        return dest

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._tmp.close()
        except OSError:
            pass
        try:
            self._temp_path.unlink(missing_ok=True)
        except OSError:
            pass

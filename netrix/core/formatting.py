"""Formatting helpers shared by views and exporters."""

from __future__ import annotations

import datetime as dt
import math

_UTC = dt.timezone.utc


def format_timestamp_utc(timestamp: float | None, *, with_date: bool = False) -> str:
    """Format an epoch timestamp in UTC without depending on the local locale."""
    if timestamp is None or not math.isfinite(timestamp):
        return "\u2014"
    moment = dt.datetime.fromtimestamp(timestamp, tz=_UTC)
    if with_date:
        return moment.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    return moment.strftime("%H:%M:%S.%f")[:-3]


def format_iso_utc(timestamp: float | None) -> str | None:
    if timestamp is None or not math.isfinite(timestamp):
        return None
    return (
        dt.datetime.fromtimestamp(timestamp, tz=_UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def format_duration(seconds: float | None) -> str:
    if seconds is None or not math.isfinite(seconds):
        return "\u2014"
    if seconds < 0:
        seconds = 0.0
    if seconds < 1:
        return f"{seconds * 1000:.0f} ms"
    if seconds < 60:
        return f"{seconds:.2f} s"
    if seconds < 3600:
        minutes, rem = divmod(seconds, 60)
        return f"{int(minutes)}m {rem:.0f}s"
    hours, rem = divmod(seconds, 3600)
    minutes = rem / 60
    return f"{int(hours)}h {minutes:.0f}m"


def format_bytes(count: int | None) -> str:
    if count is None:
        return "\u2014"
    value = float(count)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value):,} B"
            return f"{value:,.1f} {unit}"
        value /= 1024.0
    return f"{value:,.1f} TB"


def format_count(count: int | None) -> str:
    return "\u2014" if count is None else f"{count:,}"


def format_endpoint(address: str | None, port: int | None = None) -> str:
    if address is None:
        return "\u2014"
    if port is None:
        return address
    if ":" in address:  # IPv6 literals are bracketed so the port is unambiguous.
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def safe_text(value: object, *, max_length: int = 200) -> str:
    """Render arbitrary metadata safely as single-line text."""
    if value is None:
        return "\u2014"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<{len(value)} bytes>"
    try:
        text = str(value)
    except Exception:  # pragma: no cover - exotic Scapy field objects
        return "<unavailable>"
    text = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    text = "".join(ch if ch.isprintable() else "?" for ch in text)
    if len(text) > max_length:
        return text[: max_length - 1] + "\u2026"
    return text

"""Safe hexadecimal/ASCII rendering for captured bytes."""

from __future__ import annotations

DEFAULT_MAX_HEX_BYTES = 16_384
BYTES_PER_LINE = 16


def _printable(byte: int) -> str:
    return chr(byte) if 32 <= byte <= 126 else "."


def render_hexdump(data: bytes, *, max_bytes: int = DEFAULT_MAX_HEX_BYTES) -> str:
    """Return a classic offset/hex/ASCII dump.

    Captured bytes are always treated as data. The result is plain text, so
    callers must never feed it to an HTML-capable widget.
    """
    if not data:
        return "(no captured bytes)"
    view = data[: max(0, max_bytes)]
    lines: list[str] = []
    for offset in range(0, len(view), BYTES_PER_LINE):
        chunk = view[offset : offset + BYTES_PER_LINE]
        hex_cells = [f"{byte:02x}" for byte in chunk]
        if len(hex_cells) < BYTES_PER_LINE:
            hex_cells.extend(["  "] * (BYTES_PER_LINE - len(hex_cells)))
        hex_part = " ".join(hex_cells)
        # Split the 16-byte row into two groups of eight for readability.
        hex_part = f"{hex_part[:23]}  {hex_part[24:]}"
        ascii_part = "".join(_printable(byte) for byte in chunk)
        lines.append(f"{offset:08x}  {hex_part}  |{ascii_part}|")
    if len(data) > len(view):
        lines.append("")
        lines.append(f"\u2026 display limited to {len(view):,} of {len(data):,} bytes")
    return "\n".join(lines)

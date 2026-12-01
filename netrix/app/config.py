"""Application-level configuration values and local data paths."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from netrix.version import __version__

APP_NAME = "Netrix"
APP_DISPLAY_NAME = "NETRIX"
ORGANIZATION_NAME = "Netrix"
VERSION = __version__

SUPPORTED_EXTENSIONS = (".pcap", ".pcapng", ".cap")
SUPPORTED_FORMAT_LABEL = "PCAP and PCAPNG capture files"
FILE_DIALOG_FILTER = (
    "Capture files (*.pcap *.pcapng *.cap);;"
    "PCAP files (*.pcap *.cap);;"
    "PCAPNG files (*.pcapng);;"
    "All files (*.*)"
)

MAX_RECENT_FILES = 12
DEFAULT_MAX_PACKETS = 250_000
MIN_MAX_PACKETS = 1_000
MAX_MAX_PACKETS = 1_000_000
MAX_RECENT_LIMIT = 20

PREF_THEME = "appearance/theme"
PREF_MAX_PACKETS = "capture/max_packets"
PREF_LAST_DIRECTORY = "files/last_directory"

DEFAULT_THEME = "dark"
THEMES = ("dark", "light")


def default_data_dir() -> Path:
    """Return the per-user directory used for Netrix settings."""
    override = os.environ.get("NETRIX_DATA_DIR")
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = os.environ.get("APPDATA")
        if base:
            return Path(base) / APP_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    xdg = os.environ.get("XDG_DATA_HOME")
    if xdg:
        return Path(xdg) / APP_NAME
    return Path.home() / ".local" / "share" / APP_NAME


def default_database_path() -> Path:
    return default_data_dir() / "netrix.sqlite3"

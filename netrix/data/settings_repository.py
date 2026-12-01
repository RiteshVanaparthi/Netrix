"""SQLite-backed recent-file history and local preferences."""

from __future__ import annotations

import logging
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from netrix.app.config import (
    APP_NAME,
    DEFAULT_MAX_PACKETS,
    DEFAULT_THEME,
    MAX_RECENT_FILES,
    PREF_LAST_DIRECTORY,
    PREF_MAX_PACKETS,
    PREF_THEME,
    default_database_path,
)

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class RecentFile:
    path: Path
    opened_at: str

    @property
    def exists(self) -> bool:
        try:
            return self.path.is_file()
        except OSError:
            return False

    @property
    def display_name(self) -> str:
        return self.path.name or str(self.path)


class SettingsRepository:
    """Small, local SQLite store. Capture contents are never stored."""

    def __init__(self, database_path: str | Path | None = None) -> None:
        self.path = Path(database_path) if database_path else default_database_path()
        self._connection = self._open_connection(self.path)
        self._create_schema()

    @staticmethod
    def _open_connection(path: Path) -> sqlite3.Connection:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(str(path))
            connection.execute("PRAGMA journal_mode=WAL")
            return connection
        except (OSError, sqlite3.DatabaseError) as exc:
            LOGGER.warning("Local settings database could not be opened: %s", type(exc).__name__)
            return sqlite3.connect(":memory:")

    def _create_schema(self) -> None:
        try:
            with self._connection:
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS recent_files (
                        path TEXT PRIMARY KEY,
                        opened_at TEXT NOT NULL
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS preferences (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    )
                    """
                )
                self._connection.execute(
                    """
                    CREATE TABLE IF NOT EXISTS packet_bookmarks (
                        capture_path TEXT NOT NULL,
                        packet_number INTEGER NOT NULL,
                        note TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (capture_path, packet_number)
                    )
                    """
                )
        except sqlite3.DatabaseError:
            LOGGER.warning("Local settings database schema could not be created.")
            try:
                self._connection.close()
            except sqlite3.Error:
                pass
            self._connection = sqlite3.connect(":memory:")
            with self._connection:
                self._connection.execute(
                    "CREATE TABLE recent_files (path TEXT PRIMARY KEY, opened_at TEXT NOT NULL)"
                )
                self._connection.execute(
                    "CREATE TABLE preferences (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
                )
                self._connection.execute(
                    """
                    CREATE TABLE packet_bookmarks (
                        capture_path TEXT NOT NULL,
                        packet_number INTEGER NOT NULL,
                        note TEXT NOT NULL DEFAULT '',
                        created_at TEXT NOT NULL,
                        PRIMARY KEY (capture_path, packet_number)
                    )
                    """
                )

    def close(self) -> None:
        try:
            self._connection.close()
        except sqlite3.Error:
            pass

    # ------------------------------------------------------------------
    # Recent files
    # ------------------------------------------------------------------
    def add_recent(self, path: str | Path, *, opened_at: datetime | None = None) -> None:
        resolved = str(Path(path).expanduser().resolve(strict=False))
        moment = opened_at or datetime.now(tz=timezone.utc)
        stamp = moment.astimezone(timezone.utc).isoformat(timespec="microseconds")
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO recent_files (path, opened_at) VALUES (?, ?)
                ON CONFLICT(path) DO UPDATE SET opened_at = excluded.opened_at
                """,
                (resolved, stamp),
            )
            self._connection.execute(
                """
                DELETE FROM recent_files
                WHERE path NOT IN (
                    SELECT path FROM recent_files
                    ORDER BY opened_at DESC, rowid DESC LIMIT ?
                )
                """,
                (MAX_RECENT_FILES,),
            )

    def recent_files(self, limit: int = MAX_RECENT_FILES) -> list[RecentFile]:
        try:
            cursor = self._connection.execute(
                "SELECT path, opened_at FROM recent_files "
                "ORDER BY opened_at DESC, rowid DESC LIMIT ?",
                (max(1, limit),),
            )
            return [RecentFile(Path(row[0]), row[1]) for row in cursor.fetchall()]
        except sqlite3.DatabaseError:
            return []

    def remove_recent(self, path: str | Path) -> None:
        resolved = str(Path(path).expanduser().resolve(strict=False))
        with self._connection:
            self._connection.execute("DELETE FROM recent_files WHERE path = ?", (resolved,))

    def clear_recent(self) -> None:
        with self._connection:
            self._connection.execute("DELETE FROM recent_files")

    # ------------------------------------------------------------------
    # Preferences
    # ------------------------------------------------------------------
    def get_preference(self, key: str, default: str | None = None) -> str | None:
        try:
            cursor = self._connection.execute(
                "SELECT value FROM preferences WHERE key = ?", (key,)
            )
            row = cursor.fetchone()
            return row[0] if row else default
        except sqlite3.DatabaseError:
            return default

    def set_preference(self, key: str, value: str) -> None:
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO preferences (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )

    def get_int_preference(self, key: str, default: int) -> int:
        raw = self.get_preference(key)
        if raw is None:
            return default
        try:
            return int(raw)
        except (TypeError, ValueError):
            return default

    def get_theme(self) -> str:
        value = self.get_preference(PREF_THEME, DEFAULT_THEME)
        return value if value in {"dark", "light"} else DEFAULT_THEME

    def set_theme(self, theme: str) -> None:
        if theme in {"dark", "light"}:
            self.set_preference(PREF_THEME, theme)

    def get_max_packets(self) -> int:
        return self.get_int_preference(PREF_MAX_PACKETS, DEFAULT_MAX_PACKETS)

    def set_max_packets(self, value: int) -> None:
        self.set_preference(PREF_MAX_PACKETS, str(int(value)))

    def get_last_directory(self) -> Path | None:
        value = self.get_preference(PREF_LAST_DIRECTORY)
        if not value:
            return None
        directory = Path(value)
        return directory if directory.is_dir() else None

    def set_last_directory(self, directory: str | Path) -> None:
        try:
            self.set_preference(PREF_LAST_DIRECTORY, str(Path(directory)))
        except OSError:
            pass

    def describe_storage(self) -> str:
        return f"{APP_NAME} settings: {self.path}"

    # ------------------------------------------------------------------
    # Packet bookmarks
    # ------------------------------------------------------------------
    @staticmethod
    def _normalize_capture_path(path: str | Path) -> str:
        return str(Path(path).expanduser().resolve(strict=False))

    def get_bookmarks(self, capture_path: str | Path) -> dict[int, str]:
        key = self._normalize_capture_path(capture_path)
        rows = self._connection.execute(
            "SELECT packet_number, note FROM packet_bookmarks WHERE capture_path = ? ORDER BY packet_number ASC",
            (key,),
        ).fetchall()
        return {int(row[0]): str(row[1]) for row in rows}

    def set_bookmark(
        self, capture_path: str | Path, packet_number: int, note: str = ""
    ) -> None:
        key = self._normalize_capture_path(capture_path)
        stamp = datetime.now(tz=timezone.utc).isoformat(timespec="microseconds")
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO packet_bookmarks (capture_path, packet_number, note, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(capture_path, packet_number)
                DO UPDATE SET note = excluded.note
                """,
                (key, int(packet_number), note, stamp),
            )

    def remove_bookmark(self, capture_path: str | Path, packet_number: int) -> None:
        key = self._normalize_capture_path(capture_path)
        with self._connection:
            self._connection.execute(
                "DELETE FROM packet_bookmarks WHERE capture_path = ? AND packet_number = ?",
                (key, int(packet_number)),
            )

    def clear_bookmarks(self, capture_path: str | Path) -> None:
        key = self._normalize_capture_path(capture_path)
        with self._connection:
            self._connection.execute(
                "DELETE FROM packet_bookmarks WHERE capture_path = ?",
                (key,),
            )

"""Local SQLite preferences and recent-file history."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from netrix.app.config import (
    MAX_RECENT_FILES,
    default_data_dir,
    default_database_path,
)
from netrix.data.settings_repository import RecentFile, SettingsRepository


def test_data_directory_override(monkeypatch, tmp_path: Path) -> None:
    custom = tmp_path / "custom-data"
    monkeypatch.setenv("NETRIX_DATA_DIR", str(custom))
    assert default_data_dir() == custom
    assert default_database_path() == custom / "netrix.sqlite3"


def test_data_directory_uses_platform_location(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("NETRIX_DATA_DIR", raising=False)
    if os.name == "nt":
        monkeypatch.setenv("APPDATA", str(tmp_path))
        assert default_data_dir() == tmp_path / "Netrix"


def test_recent_files_add_dedupe_and_order(tmp_path: Path) -> None:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    try:
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for index in range(3):
            repository.add_recent(
                tmp_path / f"capture-{index}.pcap",
                opened_at=base + timedelta(seconds=index),
            )
        files = repository.recent_files()
        assert [recent.path.name for recent in files] == [
            "capture-2.pcap",
            "capture-1.pcap",
            "capture-0.pcap",
        ]

        repository.add_recent(
            tmp_path / "capture-0.pcap",
            opened_at=base + timedelta(seconds=10),
        )
        files = repository.recent_files()
        assert len(files) == 3
        assert files[0].path.name == "capture-0.pcap"
    finally:
        repository.close()


def test_recent_files_are_limited(tmp_path: Path) -> None:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    try:
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for index in range(MAX_RECENT_FILES + 4):
            repository.add_recent(
                tmp_path / f"capture-{index:02d}.pcap",
                opened_at=base + timedelta(seconds=index),
            )
        files = repository.recent_files()
        assert len(files) == MAX_RECENT_FILES
        assert files[0].path.name == f"capture-{MAX_RECENT_FILES + 3:02d}.pcap"
        assert all(isinstance(recent, RecentFile) for recent in files)
    finally:
        repository.close()


def test_remove_and_clear_recent(tmp_path: Path) -> None:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    try:
        repository.add_recent(tmp_path / "one.pcap")
        repository.add_recent(tmp_path / "two.pcap")
        repository.remove_recent(tmp_path / "one.pcap")
        assert [recent.path.name for recent in repository.recent_files()] == ["two.pcap"]
        repository.clear_recent()
        assert repository.recent_files() == []
    finally:
        repository.close()


def test_missing_recent_file_is_marked(tmp_path: Path) -> None:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    try:
        missing = tmp_path / "gone.pcap"
        repository.add_recent(missing)
        recent = repository.recent_files()[0]
        assert recent.exists is False
        assert recent.display_name == "gone.pcap"

        present = tmp_path / "present.pcap"
        present.write_bytes(b"abc")
        repository.add_recent(present)
        recent = repository.recent_files()[0]
        assert recent.exists is True
    finally:
        repository.close()


def test_preferences_round_trip_and_validation(tmp_path: Path) -> None:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    try:
        assert repository.get_theme() == "dark"
        repository.set_theme("light")
        assert repository.get_theme() == "light"
        repository.set_theme("not-a-theme")
        assert repository.get_theme() == "light"
        repository.set_preference("appearance/theme", "bogus")
        assert repository.get_theme() == "dark"

        repository.set_max_packets(123_456)
        assert repository.get_max_packets() == 123_456
        repository.set_preference("capture/max_packets", "not-a-number")
        assert repository.get_max_packets() == 250_000

        assert repository.get_preference("missing", "fallback") == "fallback"
        assert repository.get_int_preference("missing", 7) == 7
    finally:
        repository.close()


def test_last_directory_requires_existing_directory(tmp_path: Path) -> None:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    try:
        assert repository.get_last_directory() is None
        repository.set_last_directory(tmp_path)
        assert repository.get_last_directory() == tmp_path
        repository.set_preference("files/last_directory", str(tmp_path / "missing"))
        assert repository.get_last_directory() is None
    finally:
        repository.close()


def test_preferences_and_recents_persist(tmp_path: Path) -> None:
    database = tmp_path / "settings.sqlite3"
    first = SettingsRepository(database)
    first.set_theme("light")
    first.set_max_packets(42_000)
    first.add_recent(tmp_path / "persisted.pcap")
    first.close()

    second = SettingsRepository(database)
    try:
        assert second.get_theme() == "light"
        assert second.get_max_packets() == 42_000
        assert [recent.path.name for recent in second.recent_files()] == ["persisted.pcap"]
    finally:
        second.close()


def test_database_failure_falls_back_to_memory(tmp_path: Path) -> None:
    # Passing an existing directory as the database path makes SQLite fail to
    # open it; the repository must keep working in memory instead of crashing.
    repository = SettingsRepository(tmp_path)
    try:
        repository.set_theme("light")
        assert repository.get_theme() == "light"
        repository.add_recent(tmp_path / "still-works.pcap")
        assert len(repository.recent_files()) == 1
    finally:
        repository.close()


def test_describe_storage_mentions_settings(tmp_path: Path) -> None:
    repository = SettingsRepository(tmp_path / "settings.sqlite3")
    try:
        assert "Netrix settings:" in repository.describe_storage()
    finally:
        repository.close()

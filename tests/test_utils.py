"""Tests for utility helpers."""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from crash_report_tui import utils
from crash_report_tui.utils import Color


def test_format_size_units() -> None:
    """Sizes are rendered in the appropriate binary unit."""
    assert utils.format_size(0) == "0.0 B"
    assert utils.format_size(2048) == "2.0 KiB"
    assert utils.format_size(3 * 1024**2) == "3.0 MiB"
    assert utils.format_size(4 * 1024**3) == "4.0 GiB"
    assert utils.format_size(5 * 1024**4) == "5.0 TiB"
    assert utils.format_size(6 * 1024**5) == "6.0 PiB"


def test_format_duration_units() -> None:
    """Durations use milliseconds, seconds, minutes, or hours."""
    assert utils.format_duration(0.25) == "250ms"
    assert utils.format_duration(2.5) == "2.5s"
    assert utils.format_duration(90) == "1.5m"
    assert utils.format_duration(7200) == "2.0h"


def test_format_timestamp_relative_and_absolute() -> None:
    """Timestamps render relative units and an absolute fallback."""
    now = datetime.now()
    assert utils.format_timestamp(now - timedelta(days=2)) == "2d ago"
    assert utils.format_timestamp(now - timedelta(hours=3)) == "3h ago"
    assert utils.format_timestamp(now - timedelta(minutes=5)) == "5m ago"
    assert utils.format_timestamp(now - timedelta(seconds=5)) == "just now"
    assert utils.format_timestamp(now, relative=False) == now.strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def test_truncate() -> None:
    """Short strings are unchanged and long strings get the suffix."""
    assert utils.truncate("short", 10) == "short"
    assert utils.truncate("abcdefghij", 7) == "abcdef…"


def test_executable_and_tool_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tool lookups use shutil.which and expose the expected result shape."""
    monkeypatch.setattr(utils.shutil, "which", lambda name: f"/usr/bin/{name}")

    assert utils.get_executable_path("gdb") == Path("/usr/bin/gdb")
    assert utils.is_tool_available("gdb")

    monkeypatch.setattr(utils.shutil, "which", lambda name: None)
    assert utils.get_executable_path("gdb") is None

    monkeypatch.setattr(
        utils.shutil,
        "which",
        lambda name: "/usr/bin/gdb" if name in ("gdb", "eu-stack") else None,
    )
    tools = utils.get_available_tools()
    assert tools["gdb"] is True
    assert tools["eu-stack"] is True
    assert tools["readelf"] is False


def test_config_path_helpers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Config helpers create and return the XDG config path."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

    config_dir = utils.ensure_config_dir()

    assert config_dir == tmp_path / "crash_report_tui"
    assert config_dir.is_dir()
    assert utils.get_config_path() == config_dir / "config.toml"


def test_parse_signal_name() -> None:
    """Signal names, prefixed names, numbers, and invalid values are handled."""
    assert utils.parse_signal_name("SIGSEGV") == 11
    assert utils.parse_signal_name("segv") == 11
    assert utils.parse_signal_name("11") == 11
    assert utils.parse_signal_name("not-a-signal") is None


def test_get_signal_name() -> None:
    """Known signals get their name and unknown numbers get SIG<n>."""
    assert utils.get_signal_name(11) == "SIGSEGV"
    assert utils.get_signal_name(999) == "SIG999"


def test_wipe_bytearray() -> None:
    """Mutable secret buffers are overwritten with zeros."""
    buffer = bytearray(b"secret")

    utils.wipe_bytearray(buffer)

    assert buffer == bytearray(b"\x00" * 6)


def test_signal_color() -> None:
    """Signal groups map to their documented colors."""
    assert Color.signal_color("SIGSEGV") == Color.RED
    assert Color.signal_color("SIGABRT") == Color.YELLOW
    assert Color.signal_color("SIGTERM") == Color.MAGENTA
    assert Color.signal_color("SIGUSR1") == Color.WHITE

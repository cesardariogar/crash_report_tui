"""Utility functions for crash report TUI."""

from __future__ import annotations

import os
import shutil
from datetime import datetime
from pathlib import Path


def format_size(bytes_: int) -> str:
    """Format bytes as human-readable string."""
    size = float(bytes_)
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PiB"


def format_duration(seconds: float) -> str:
    """Format duration as human-readable string."""
    if seconds < 1:
        return f"{seconds * 1000:.0f}ms"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes = seconds / 60
    if minutes < 60:
        return f"{minutes:.1f}m"
    hours = minutes / 60
    return f"{hours:.1f}h"


def format_timestamp(timestamp: datetime, relative: bool = True) -> str:
    """Format timestamp for display."""
    if relative:
        delta = datetime.now() - timestamp
        if delta.days > 0:
            return f"{delta.days}d ago"
        hours = delta.seconds // 3600
        if hours > 0:
            return f"{hours}h ago"
        minutes = (delta.seconds % 3600) // 60
        if minutes > 0:
            return f"{minutes}m ago"
        return "just now"
    return timestamp.strftime("%Y-%m-%d %H:%M:%S")


def wipe_bytearray(buffer: bytearray) -> None:
    """Best-effort overwrite of a mutable secret buffer."""
    for index in range(len(buffer)):
        buffer[index] = 0


def harden_process_memory() -> None:
    """Disable core dumps and make the process non-dumpable where possible."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, OSError, ValueError):
        pass

    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE
    except (OSError, AttributeError):
        pass


def truncate(text: str, max_length: int, suffix: str = "…") -> str:
    """Truncate text to max length."""
    if len(text) <= max_length:
        return text
    return text[: max_length - len(suffix)] + suffix


def get_executable_path(name: str) -> Path | None:
    """Find executable in PATH."""
    path = shutil.which(name)
    return Path(path) if path else None


def is_tool_available(name: str) -> bool:
    """Check if a command-line tool is available."""
    return shutil.which(name) is not None


def get_available_tools() -> dict[str, bool]:
    """Check availability of analysis tools."""
    return {
        "coredumpctl": is_tool_available("coredumpctl"),
        "eu-stack": is_tool_available("eu-stack"),
        "gdb": is_tool_available("gdb"),
        "addr2line": is_tool_available("addr2line"),
        "readelf": is_tool_available("readelf"),
        "objdump": is_tool_available("objdump"),
    }


def ensure_config_dir() -> Path:
    """Get/create config directory."""
    config_dir = (
        Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
        / "crash_report_tui"
    )
    config_dir.mkdir(parents=True, exist_ok=True)
    return config_dir


def get_config_path() -> Path:
    """Get config file path."""
    return ensure_config_dir() / "config.toml"


def parse_signal_name(signal_str: str) -> int | None:
    """Parse signal name or number to signal number."""
    import signal

    signal_str = signal_str.upper()
    if signal_str.startswith("SIG"):
        signal_str = signal_str[3:]

    # Try by name
    try:
        return int(getattr(signal, f"SIG{signal_str}"))
    except (AttributeError, TypeError, ValueError):
        pass

    # Try by number
    try:
        return int(signal_str)
    except ValueError:
        pass

    return None


def get_signal_name(signum: int) -> str:
    """Get signal name from number."""
    import signal

    for name in dir(signal):
        if name.startswith("SIG") and not name.startswith("SIG_"):
            try:
                if getattr(signal, name) == signum:
                    return name
            except (ValueError, AttributeError):
                pass
    return f"SIG{signum}"


class Color:
    """ANSI color constants for terminal output."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"
    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"

    @classmethod
    def signal_color(cls, signame: str) -> str:
        """Get color for signal type."""
        if signame in ("SIGSEGV", "SIGBUS", "SIGILL", "SIGFPE"):
            return cls.RED
        if signame in ("SIGABRT", "SIGSYS", "SIGTRAP"):
            return cls.YELLOW
        if signame in ("SIGKILL", "SIGTERM", "SIGQUIT"):
            return cls.MAGENTA
        return cls.WHITE
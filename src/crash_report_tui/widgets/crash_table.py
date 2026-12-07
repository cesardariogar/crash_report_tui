"""Custom crash table widget."""

from __future__ import annotations

from typing import Any

from textual.widgets import DataTable
from textual.widgets.data_table import ColumnKey

from crash_report_tui.models import CrashReport
from crash_report_tui.utils import format_timestamp


class CrashTable(DataTable):
    """DataTable specialized for displaying crash reports."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.show_header = True
        self.cursor_type = "row"
        self.zebra_stripes = True
        columns = self.add_columns(
            "Sel",
            "Time",
            "PID",
            "Signal",
            "Executable",
            "Frames",
            "Symbols",
            "ID",
        )
        self.selection_column_key: ColumnKey = columns[0]

    def add_crash(self, crash: CrashReport, *, marked: bool = False) -> None:
        """Add a crash report as a row."""
        self.add_row(
            "☑" if marked else "☐",
            format_timestamp(crash.timestamp, relative=True),
            str(crash.pid),
            crash.signal.name,
            crash.executable,
            str(len(crash.stack_frames)),
            "✓" if crash.has_symbols() else "✗",
            crash.short_id,
            key=crash.id,
        )

    def clear_crashes(self) -> None:
        """Clear all crashes."""
        self.clear()
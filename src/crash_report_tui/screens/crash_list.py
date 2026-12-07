"""Crash list screen for browsing crashes."""

from __future__ import annotations

from typing import Protocol, cast

from textual import on
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, Label, Static

from crash_report_tui.models import CrashReport
from crash_report_tui.widgets.crash_table import CrashTable


class CrashReportAppProtocol(Protocol):
    """Subset of the app API used by this screen."""

    def show_crash_details(self, crash: CrashReport) -> None: ...

    async def action_refresh(self) -> None: ...


class CrashListScreen(Screen):
    """Screen showing list of crashes."""

    BINDINGS = [
        ("enter", "view_details", "View Details"),
        ("/", "focus_search", "Search"),
        ("escape", "clear_search", "Clear Search"),
        ("r", "refresh", "Refresh"),
        ("q", "app.quit", "Quit"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self.crashes: list[CrashReport] = []
        self.filtered_crashes: list[CrashReport] = []
        self.search_query = ""

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Container(
            Horizontal(
                Label("Crash Reports", classes="title"),
                Input(
                    placeholder="Search crashes... (press /)",
                    id="search_input",
                    classes="search-input",
                ),
                id="header",
            ),
            Vertical(
                CrashTable(id="crash_table"),
                id="table_container",
            ),
            Static("", id="status_bar"),
            id="main_container",
        )
        yield Footer()

    async def on_mount(self) -> None:
        """Initialize the screen."""
        table = self.query_one("#crash_table", CrashTable)
        table.focus()

    async def update_crashes(self, crashes: list[CrashReport]) -> None:
        """Update the crash list."""
        self.crashes = crashes
        self._apply_filter()
        self._update_status()

    def _apply_filter(self) -> None:
        """Apply search filter to crashes."""
        if not self.search_query:
            self.filtered_crashes = self.crashes
        else:
            query = self.search_query.lower()
            self.filtered_crashes = [
                c
                for c in self.crashes
                if query in c.executable.lower()
                or query in str(c.pid)
                or query in c.signal.name.lower()
                or query in c.short_id.lower()
            ]
        self._update_table()

    def _update_table(self) -> None:
        """Update the DataTable with filtered crashes."""
        table = self.query_one("#crash_table", CrashTable)
        table.clear()
        for crash in self.filtered_crashes:
            table.add_crash(crash)

    def _update_status(self) -> None:
        """Update status bar."""
        status = self.query_one("#status_bar", Static)
        total = len(self.crashes)
        shown = len(self.filtered_crashes)
        if self.search_query:
            status.update(f"Showing {shown} of {total} crashes (filtered)")
        else:
            status.update(f"{total} crashes")

    def get_selected_crash(self) -> CrashReport | None:
        """Get currently selected crash."""
        table = self.query_one("#crash_table", CrashTable)
        row_index = table.cursor_row
        if row_index is not None and 0 <= row_index < len(self.filtered_crashes):
            return self.filtered_crashes[row_index]
        return None

    def action_focus_search(self) -> None:
        """Focus the search input."""
        search_input = self.query_one("#search_input", Input)
        search_input.focus()

    def action_clear_search(self) -> None:
        """Clear search filter."""
        search_input = self.query_one("#search_input", Input)
        search_input.value = ""
        self.search_query = ""
        self._apply_filter()
        table = self.query_one("#crash_table", CrashTable)
        table.focus()

    @on(Input.Changed, "#search_input")
    def on_search_changed(self, event: Input.Changed) -> None:
        """Handle search input change."""
        self.search_query = event.value
        self._apply_filter()

    @on(DataTable.RowSelected, "#crash_table")
    async def on_row_selected(self, event: DataTable.RowSelected) -> None:
        """Handle row selection."""
        await self.action_view_details()

    async def action_view_details(self) -> None:
        """View details of selected crash."""
        crash = self.get_selected_crash()
        if crash:
            cast(CrashReportAppProtocol, self.app).show_crash_details(crash)

    async def action_refresh(self) -> None:
        """Trigger refresh."""
        await cast(CrashReportAppProtocol, self.app).action_refresh()

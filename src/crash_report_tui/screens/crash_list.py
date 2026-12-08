"""Crash list screen for browsing crashes."""

from __future__ import annotations

from typing import Protocol, cast

from textual import on
from textual.app import ComposeResult
from textual.containers import Container, Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, Label, Static

from crash_report_tui.models import CrashReport
from crash_report_tui.parser import DeleteResult
from crash_report_tui.screens.dialogs import DeleteConfirmScreen, SudoPasswordScreen
from crash_report_tui.utils import wipe_bytearray
from crash_report_tui.widgets.crash_table import CrashTable


class CrashReportAppProtocol(Protocol):
    """Subset of the app API used by this screen."""

    def show_crash_details(self, crash: CrashReport) -> None: ...

    async def action_refresh(self) -> None: ...

    async def delete_crashes(
        self, crashes: list[CrashReport], *, sudo_password: bytearray | None = None
    ) -> DeleteResult: ...

    async def remove_crashes(self, crash_ids: set[str]) -> None: ...


class CrashListScreen(Screen):
    """Screen showing list of crashes."""

    BINDINGS = [
        ("enter", "view_details", "View Details"),
        ("space", "toggle_mark", "Mark"),
        ("x", "delete_marked", "Delete Marked"),
        ("X", "delete_all", "Delete All"),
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
        self.marked: set[str] = set()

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
        self.marked &= {crash.id for crash in crashes}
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
        cursor_row = table.cursor_row
        table.clear()
        for crash in self.filtered_crashes:
            table.add_crash(crash, marked=crash.id in self.marked)
        if self.filtered_crashes:
            last_row = len(self.filtered_crashes) - 1
            table.move_cursor(row=min(max(cursor_row, 0), last_row))

    def _update_status(self) -> None:
        """Update status bar."""
        status = self.query_one("#status_bar", Static)
        total = len(self.crashes)
        shown = len(self.filtered_crashes)
        if self.search_query:
            summary = f"Showing {shown} of {total} crashes (filtered)"
        else:
            summary = f"{total} crashes"
        if self.marked:
            summary += f" | {len(self.marked)} marked"
        status.update(summary)

    def get_selected_crash(self) -> CrashReport | None:
        """Get currently selected crash."""
        table = self.query_one("#crash_table", CrashTable)
        row_index = table.cursor_row
        if row_index is not None and 0 <= row_index < len(self.filtered_crashes):
            return self.filtered_crashes[row_index]
        return None

    def action_toggle_mark(self) -> None:
        """Toggle the mark on the currently selected crash."""
        crash = self.get_selected_crash()
        if crash is None:
            return

        table = self.query_one("#crash_table", CrashTable)
        if crash.id in self.marked:
            self.marked.remove(crash.id)
        else:
            self.marked.add(crash.id)
        table.update_cell(
            crash.id,
            table.selection_column_key,
            "☑" if crash.id in self.marked else "☐",
        )
        self._update_status()

    def action_delete_marked(self) -> None:
        """Delete the checked crash dumps."""
        crashes = [crash for crash in self.crashes if crash.id in self.marked]
        if not crashes:
            self.notify("No crashes marked for deletion", severity="warning")
            return
        self.run_worker(self._delete_crashes(crashes), exclusive=True, group="delete")

    def action_delete_all(self) -> None:
        """Delete every crash dump in the report."""
        if not self.crashes:
            self.notify("No crashes to delete", severity="warning")
            return
        self.run_worker(
            self._delete_crashes(list(self.crashes)),
            exclusive=True,
            group="delete",
        )

    async def _delete_crashes(self, crashes: list[CrashReport]) -> None:
        """Confirm and delete the given crashes."""
        delete_all = len(crashes) == len(self.crashes)
        confirmed = await self.app.push_screen_wait(
            DeleteConfirmScreen(len(crashes), delete_all=delete_all)
        )
        if not confirmed:
            return

        app = cast(CrashReportAppProtocol, self.app)
        result = await app.delete_crashes(crashes)

        if result.needs_password and result.failed:
            remaining = [crash for crash, _ in result.failed]
            password = await self.app.push_screen_wait(SudoPasswordScreen())
            if password is not None:
                try:
                    retry = await app.delete_crashes(remaining, sudo_password=password)
                finally:
                    wipe_bytearray(password)
                result.deleted.extend(retry.deleted)
                result.failed = retry.failed

        deleted_ids = {crash.id for crash in result.deleted}
        if deleted_ids:
            self.marked -= deleted_ids
            await app.remove_crashes(deleted_ids)

        if result.failed:
            _, error = result.failed[0]
            self.notify(
                f"Deleted {len(result.deleted)}, failed {len(result.failed)}: {error}",
                title="Delete",
                severity="error",
            )
        else:
            self.notify(
                f"Deleted {len(result.deleted)} crash dump(s)",
                title="Deleted",
                severity="information",
            )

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

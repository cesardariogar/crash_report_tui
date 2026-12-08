"""Main Textual application for crash report TUI."""

from __future__ import annotations

from textual.app import App
from textual.binding import Binding

from crash_report_tui.models import CrashReport
from crash_report_tui.parser import DeleteResult, Parser
from crash_report_tui.screens.crash_detail import CrashDetailScreen
from crash_report_tui.screens.crash_list import CrashListScreen
from crash_report_tui.utils import harden_process_memory


class CrashReportApp(App):
    """Main application for browsing crash reports."""

    TITLE = "Crash Report TUI"
    SUB_TITLE = "systemd-coredump browser"
    CSS_PATH = "app.tcss"

    BINDINGS = [
        Binding("q", "quit", "Quit", show=True),
        Binding("r", "refresh", "Refresh", show=True),
        Binding("/", "search", "Search", show=True),
        Binding("enter", "view_details", "View Details", show=True),
        Binding("escape", "back", "Back", show=True),
        Binding("d", "toggle_dark", "Toggle Dark Mode", show=False),
    ]

    SCREENS = {
        "crash_list": CrashListScreen,
    }

    def __init__(self) -> None:
        super().__init__()
        self.parser = Parser()
        self.crashes: list[CrashReport] = []
        self.selected_crash: CrashReport | None = None
        self._loading = False

    async def on_mount(self) -> None:
        """Initialize the app and load crashes."""
        harden_process_memory()
        self.push_screen("crash_list")
        await self.refresh_crashes()

    async def refresh_crashes(self) -> None:
        """Refresh the crash list from coredumpctl."""
        if self._loading:
            return

        self._loading = True
        self.notify("Loading crashes...", title="Loading", severity="information")

        try:
            crashes = await self.parser.list_crashes()
            self.crashes = crashes

            crash_list_screen = self.get_screen("crash_list")
            if isinstance(crash_list_screen, CrashListScreen):
                await crash_list_screen.update_crashes(crashes)

            self.notify(
                f"Loaded {len(crashes)} crashes", title="Done", severity="information"
            )
        except Exception as e:
            self.notify(f"Failed to load crashes: {e}", title="Error", severity="error")
        finally:
            self._loading = False

    async def action_refresh(self) -> None:
        """Refresh crash list."""
        await self.refresh_crashes()

    async def delete_crashes(
        self, crashes: list[CrashReport], *, sudo_password: bytearray | None = None
    ) -> DeleteResult:
        """Delete the given crash dumps."""
        return await self.parser.delete_crashes(crashes, sudo_password=sudo_password)

    async def remove_crashes(self, crash_ids: set[str]) -> None:
        """Remove crashes from the in-memory list without re-reading coredumpctl."""
        self.crashes = [crash for crash in self.crashes if crash.id not in crash_ids]
        crash_list_screen = self.get_screen("crash_list")
        if isinstance(crash_list_screen, CrashListScreen):
            await crash_list_screen.update_crashes(self.crashes)

    def action_search(self) -> None:
        """Focus search in crash list."""
        if not isinstance(self.screen, CrashListScreen):
            return
        self.screen.action_focus_search()

    def action_view_details(self) -> None:
        """View details of selected crash."""
        if not isinstance(self.screen, CrashListScreen):
            return
        crash = self.screen.get_selected_crash()
        if crash:
            self.show_crash_details(crash)

    async def action_back(self) -> None:
        """Go back to crash list."""
        if len(self.screen_stack) > 1:
            self.pop_screen()

    def action_toggle_dark(self) -> None:
        """Toggle dark mode."""
        self.theme = "textual-dark" if self.theme == "textual-light" else "textual-light"

    def show_crash_details(self, crash: CrashReport) -> None:
        """Show detailed view for a crash."""
        self.selected_crash = crash
        detail_screen = CrashDetailScreen(crash)
        self.push_screen(detail_screen)

        self.run_worker(self._load_crash_details(crash, detail_screen), exclusive=True)

    async def _load_crash_details(
        self, crash: CrashReport, detail_screen: CrashDetailScreen
    ) -> None:
        """Load detailed crash information."""
        try:
            detailed = await self.parser.load_crash_details(crash)
            await detail_screen.update_crash(detailed)
        except Exception as e:
            self.notify(f"Failed to load details: {e}", title="Error", severity="error")

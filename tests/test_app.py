"""Tests for the crash report TUI application."""

from __future__ import annotations

from datetime import datetime
from unittest.mock import AsyncMock, patch

import pytest
from textual.app import App

from crash_report_tui.app import CrashReportApp
from crash_report_tui.models import CrashReport, SignalInfo
from crash_report_tui.parser import DeleteResult
from crash_report_tui.screens.crash_list import CrashListScreen


@pytest.fixture
def sample_crashes() -> list[CrashReport]:
    """Create sample crash reports for testing."""
    return [
        CrashReport(
            id=f"boot123-{i}-1699900000000000",
            pid=10000 + i,
            tid=10000 + i,
            uid=1000,
            gid=1000,
            executable=f"app{i}",
            timestamp=datetime(2023, 11, 13, 12, 0, i),
            boot_id="boot1234567890abcdef",
            machine_id="machine1234567890abcdef",
            signal=SignalInfo(number=11, name="SIGSEGV", description="Segmentation fault"),
            cmdline=[f"app{i}", "--arg"],
        )
        for i in range(5)
    ]


@pytest.fixture
async def app(monkeypatch: pytest.MonkeyPatch) -> CrashReportApp:
    """Create app instance for testing without touching the real coredumpctl."""
    app = CrashReportApp()

    async def fake_list() -> list[CrashReport]:
        return []

    async def fake_details(crash: CrashReport) -> CrashReport:
        return crash

    monkeypatch.setattr(app.parser, "list_crashes", fake_list)
    monkeypatch.setattr(app.parser, "load_crash_details", fake_details)

    async with app.run_test() as pilot:
        app.pilot = pilot  # type: ignore[attr-defined]
        yield app


@pytest.mark.asyncio
async def test_app_initialization(app: CrashReportApp) -> None:
    """Test app initializes correctly."""
    assert isinstance(app, App)
    assert app.TITLE == "Crash Report TUI"
    assert hasattr(app, "parser")
    assert hasattr(app, "crashes")


@pytest.mark.asyncio
async def test_refresh_success_does_not_notify(
    app: CrashReportApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A successful refresh starts normally without informational popups."""
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_notify(message: str, **kwargs: object) -> None:
        calls.append((message, kwargs))

    monkeypatch.setattr(app, "notify", fake_notify)

    await app.refresh_crashes()

    assert calls == []


@pytest.mark.asyncio
async def test_refresh_error_notifies(
    app: CrashReportApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Refresh failures still raise an error notification."""
    calls: list[tuple[str, dict[str, object]]] = []

    def fake_notify(message: str, **kwargs: object) -> None:
        calls.append((message, kwargs))

    async def fail_list() -> list[CrashReport]:
        raise RuntimeError("boom")

    monkeypatch.setattr(app, "notify", fake_notify)
    monkeypatch.setattr(app.parser, "list_crashes", fail_list)

    await app.refresh_crashes()

    assert len(calls) == 1
    assert calls[0][1]["severity"] == "error"


@pytest.mark.asyncio
async def test_crash_list_screen_mount(
    app: CrashReportApp, sample_crashes: list[CrashReport]
) -> None:
    """Test crash list screen mounts and displays crashes."""
    # Push crash list screen
    await app.push_screen("crash_list")
    screen = app.get_screen("crash_list")
    assert isinstance(screen, CrashListScreen)

    # Update with sample crashes
    await screen.update_crashes(sample_crashes)

    # Check table has rows
    table = screen.query_one("#crash_table")
    assert table.row_count == 5


@pytest.mark.asyncio
async def test_crash_list_search_filter(
    app: CrashReportApp, sample_crashes: list[CrashReport]
) -> None:
    """Test search filtering in crash list."""
    await app.push_screen("crash_list")
    screen = app.get_screen("crash_list")
    await screen.update_crashes(sample_crashes)

    # Search for "app1"
    search_input = screen.query_one("#search_input")
    search_input.value = "app1"
    screen.search_query = "app1"
    screen._apply_filter()

    # Should filter to 1 result
    assert len(screen.filtered_crashes) == 1
    assert screen.filtered_crashes[0].executable == "app1"


@pytest.mark.asyncio
async def test_crash_list_clear_search(
    app: CrashReportApp, sample_crashes: list[CrashReport]
) -> None:
    """Test clearing search restores full list."""
    await app.push_screen("crash_list")
    screen = app.get_screen("crash_list")
    await screen.update_crashes(sample_crashes)

    # Apply filter
    screen.search_query = "app1"
    screen._apply_filter()
    assert len(screen.filtered_crashes) == 1

    # Clear search
    screen.action_clear_search()
    assert len(screen.filtered_crashes) == 5
    assert screen.search_query == ""


@pytest.mark.asyncio
async def test_get_selected_crash(app: CrashReportApp, sample_crashes: list[CrashReport]) -> None:
    """Test getting selected crash from list."""
    await app.push_screen("crash_list")
    screen = app.get_screen("crash_list")
    await screen.update_crashes(sample_crashes)

    table = screen.query_one("#crash_table")
    table.move_cursor(row=2)
    selected = screen.get_selected_crash()

    assert selected is not None
    assert selected.pid == 10002


@pytest.mark.asyncio
async def test_toggle_mark(
    app: CrashReportApp, sample_crashes: list[CrashReport]
) -> None:
    """Space marks and unmarks the selected crash."""
    screen = app.get_screen("crash_list")
    app.crashes = list(sample_crashes)
    await screen.update_crashes(sample_crashes)

    table = screen.query_one("#crash_table")
    table.move_cursor(row=0)

    screen.action_toggle_mark()
    assert sample_crashes[0].id in screen.marked
    assert table.get_row_at(0)[0] == "☑"
    assert "1 marked" in screen.query_one("#status_bar").render().plain

    screen.action_toggle_mark()
    assert screen.marked == set()
    assert table.get_row_at(0)[0] == "☐"


@pytest.mark.asyncio
async def test_delete_marked(
    app: CrashReportApp,
    sample_crashes: list[CrashReport],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deleting marked crashes removes them from the app and table."""
    screen = app.get_screen("crash_list")
    app.crashes = list(sample_crashes)
    await screen.update_crashes(sample_crashes)

    table = screen.query_one("#crash_table")
    table.move_cursor(row=0)
    screen.action_toggle_mark()

    async def fake_delete(
        crashes: list[CrashReport], *, sudo_password: bytearray | None = None
    ) -> DeleteResult:
        return DeleteResult(deleted=list(crashes))

    monkeypatch.setattr(app.parser, "delete_crashes", fake_delete)
    app.push_screen_wait = AsyncMock(return_value=True)  # type: ignore[method-assign]

    screen.action_delete_marked()
    await app.pilot.pause()  # type: ignore[attr-defined]

    assert sample_crashes[0].id not in {crash.id for crash in app.crashes}
    assert table.row_count == 4


@pytest.mark.asyncio
async def test_action_view_details(app: CrashReportApp, sample_crashes: list[CrashReport]) -> None:
    """Test viewing crash details."""
    screen = app.get_screen("crash_list")
    await screen.update_crashes(sample_crashes)

    table = screen.query_one("#crash_table")
    table.move_cursor(row=1)

    # Trigger view details
    await screen.action_view_details()
    await app.pilot.pause()  # type: ignore[attr-defined]

    # Should have pushed detail screen (default + crash_list + crash_detail)
    assert len(app.screen_stack) == 3
    detail_screen = app.screen
    assert hasattr(detail_screen, "crash")
    assert detail_screen.crash.pid == 10001


@pytest.mark.asyncio
async def test_crash_detail_screen_compose(
    app: CrashReportApp, sample_crashes: list[CrashReport]
) -> None:
    """Test crash detail screen composes correctly."""
    from crash_report_tui.screens.crash_detail import CrashDetailScreen

    crash = sample_crashes[0]
    detail_screen = CrashDetailScreen(crash)
    await app.push_screen(detail_screen)

    # Check tabs exist
    tabs = detail_screen.query_one("#detail_tabs")
    assert tabs is not None

    # Check overview content
    overview = detail_screen.query_one("#tab_overview .overview-content")
    assert overview is not None
    assert "app0" in overview.render().plain  # type: ignore

    # Check stack trace table
    stack_table = detail_screen.query_one("#stack_table")
    assert stack_table is not None

    # Check registers tab
    regs_content = detail_screen.query_one("#tab_registers .registers-content")
    assert regs_content is not None


@pytest.mark.asyncio
async def test_key_bindings(app: CrashReportApp) -> None:
    """Test key bindings are registered."""
    bindings = {b.key: b.action for b in app.BINDINGS}
    assert "q" in bindings
    assert "r" in bindings
    assert "/" in bindings
    assert "enter" in bindings
    assert "escape" in bindings
    assert "d" in bindings


@pytest.mark.asyncio
async def test_refresh_action(app: CrashReportApp) -> None:
    """Test refresh action triggers parser."""
    with patch.object(app.parser, "list_crashes", new_callable=AsyncMock) as mock_list:
        mock_list.return_value = []

        await app.action_refresh()

        mock_list.assert_called_once()


@pytest.mark.asyncio
async def test_toggle_dark(app: CrashReportApp) -> None:
    """Test dark mode toggle."""
    initial = app.theme
    app.action_toggle_dark()
    assert app.theme != initial
    app.action_toggle_dark()
    assert app.theme == initial


@pytest.mark.asyncio
async def test_crash_table_widget(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test CrashTable widget directly."""
    from crash_report_tui.widgets.crash_table import CrashTable

    app = CrashReportApp()

    async def fake_list() -> list[CrashReport]:
        return []

    monkeypatch.setattr(app.parser, "list_crashes", fake_list)
    async with app.run_test():
        table = CrashTable()
        crash = CrashReport(
            id="test-123",
            pid=12345,
            tid=12345,
            uid=1000,
            gid=1000,
            executable="testapp",
            timestamp=datetime.now(),
            boot_id="boot",
            machine_id="machine",
            signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
            stack_frames=[],
        )

        table.add_crash(crash)
        assert table.row_count == 1

        row = table.get_row_at(0)
        assert "testapp" in row
        assert "12345" in row
        assert "SIGSEGV" in row
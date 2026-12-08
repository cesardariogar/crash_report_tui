"""Tests for modal and detail screens."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
from textual.widgets import Button, DataTable, Input, Static

from crash_report_tui.app import CrashReportApp
from crash_report_tui.models import (
    CrashReport,
    MemoryMapEntry,
    RegisterState,
    SignalInfo,
    StackFrame,
)
from crash_report_tui.screens.crash_detail import CrashDetailScreen
from crash_report_tui.screens.crash_list import CrashListScreen
from crash_report_tui.screens.dialogs import DeleteConfirmScreen, SudoPasswordScreen


@pytest.fixture
async def app(monkeypatch: pytest.MonkeyPatch) -> CrashReportApp:
    """Create a running app without touching real crash data."""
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


def make_detailed_crash() -> CrashReport:
    """Build a crash report with every detail view populated."""
    return CrashReport(
        id="boot-123",
        pid=123,
        tid=123,
        uid=1000,
        gid=1000,
        executable="app",
        timestamp=datetime.now(),
        boot_id="boot-id",
        machine_id="machine-id",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
        executable_path=Path("/usr/bin/app"),
        core_path=Path("/var/lib/systemd/coredump/core.app.1000.boot.123.1.zst"),
        stack_frames=[
            StackFrame(
                0,
                0x1234,
                "main",
                "app",
                0x10,
                source_file="main.c",
                source_line=7,
            ),
            StackFrame(1, 0x5678, "??", "??", 0, source_file="other.c"),
        ],
        registers=RegisterState(
            registers={"rax": 1, "rip": 2, "r8": 3, "cs": 4, "eflags": 5, "foo": 6}
        ),
        memory_maps=[
            MemoryMapEntry(
                start=0x1000,
                end=0x2000,
                permissions="r-xp",
                offset=0x10,
                device="00:00",
                inode=7,
                pathname="/usr/bin/app",
            )
        ],
        cmdline=["/usr/bin/app", "--flag"],
        cgroup="/user.slice/app.scope",
        systemd_unit="app.service",
        raw_coredumpctl_json={"pid": 123, "exe": "/usr/bin/app"},
    )


@pytest.mark.asyncio
async def test_delete_confirm_dialog_actions(app: CrashReportApp) -> None:
    """Confirmation dialogs render, confirm, cancel, and react to buttons."""
    results: list[bool] = []

    screen = DeleteConfirmScreen(1)
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]
    message = screen.query_one(".dialog-message", Static).render().plain
    assert "1 marked crash" in message
    screen.action_confirm()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results == [True]

    screen = DeleteConfirmScreen(2, delete_all=True)
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]
    message = screen.query_one(".dialog-message", Static).render().plain
    assert "all 2 crashes" in message
    screen.action_cancel()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results[-1] is False

    screen = DeleteConfirmScreen(1)
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]
    screen.query_one("#confirm_delete", Button).press()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results[-1] is True

    screen = DeleteConfirmScreen(1)
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]
    screen.query_one("#cancel_delete", Button).press()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results[-1] is False


@pytest.mark.asyncio
async def test_sudo_password_dialog_valid_and_buttons(
    app: CrashReportApp,
) -> None:
    """The sudo dialog submits bytearray passwords and supports buttons."""
    results: list[bytearray | None] = []

    screen = SudoPasswordScreen()
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]
    password_input = screen.query_one("#sudo_password", Input)
    assert password_input.password is True
    password_input.value = "secret"
    screen._submit()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results == [bytearray(b"secret")]

    screen = SudoPasswordScreen()
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]
    screen.query_one("#sudo_password", Input).value = "from-button"
    screen.query_one("#confirm_sudo", Button).press()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results[-1] == bytearray(b"from-button")

    screen = SudoPasswordScreen()
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]
    screen.query_one("#cancel_sudo", Button).press()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results[-1] is None


@pytest.mark.asyncio
async def test_sudo_password_dialog_rejects_control_characters(
    app: CrashReportApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Control characters are rejected, the input is cleared, and focus returns."""
    results: list[bytearray | None] = []
    screen = SudoPasswordScreen()
    app.push_screen(screen, callback=results.append)
    await app.pilot.pause()  # type: ignore[attr-defined]

    class FakeInput:
        def __init__(self) -> None:
            self.value = "bad\npassword"
            self.focused = False

        def focus(self) -> None:
            self.focused = True

    fake_input = FakeInput()
    notifications: list[tuple[tuple[object, ...], dict[str, object]]] = []
    monkeypatch.setattr(screen, "query_one", lambda *args, **kwargs: fake_input)
    monkeypatch.setattr(
        screen,
        "notify",
        lambda *args, **kwargs: notifications.append((args, kwargs)),
    )

    screen._submit()
    await app.pilot.pause()  # type: ignore[attr-defined]

    assert fake_input.value == ""
    assert fake_input.focused is True
    assert notifications
    assert results == []

    fake_input.value = "valid"
    screen._submit()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert results == [bytearray(b"valid")]


@pytest.mark.asyncio
async def test_crash_detail_populates_tables_and_actions(
    app: CrashReportApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detail views populate frames/maps and support copy and back actions."""
    crash = make_detailed_crash()
    detail = CrashDetailScreen(crash)
    app.push_screen(detail)
    await app.pilot.pause()  # type: ignore[attr-defined]

    registers = detail.query_one("#tab_registers .registers-content", Static)
    assert "RAX" in registers.render().plain
    assert "FOO" in registers.render().plain

    await detail.update_crash(crash)

    stack_table = detail.query_one("#stack_table", DataTable)
    maps_table = detail.query_one("#maps_table", DataTable)
    assert stack_table.row_count == 2
    assert maps_table.row_count == 1

    copied: list[str] = []
    monkeypatch.setattr(app, "copy_to_clipboard", lambda text: copied.append(text))
    detail.action_copy_stack()
    assert "main.c:7" in copied[0]
    assert "other.c" in copied[0]

    detail.action_back()
    await app.pilot.pause()  # type: ignore[attr-defined]
    assert app.screen is not detail


@pytest.mark.asyncio
async def test_app_navigation_guards(app: CrashReportApp) -> None:
    """App-level search/details guards only act on the crash list screen."""
    crash = make_detailed_crash()
    detail = CrashDetailScreen(crash)
    await app.push_screen(detail)

    app.action_search()
    app.action_view_details()
    await app.action_back()

    assert app.screen is not detail
    assert isinstance(app.screen, CrashListScreen)


@pytest.mark.asyncio
async def test_load_details_error_notifies(
    app: CrashReportApp, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detail loading failures produce an error notification."""
    crash = make_detailed_crash()
    detail = CrashDetailScreen(crash)
    calls: list[tuple[str, dict[str, object]]] = []

    async def fail_details(crash: CrashReport) -> CrashReport:
        raise RuntimeError("cannot load")

    def fake_notify(message: str, **kwargs: object) -> None:
        calls.append((message, kwargs))

    monkeypatch.setattr(app.parser, "load_crash_details", fail_details)
    monkeypatch.setattr(app, "notify", fake_notify)

    await app._load_crash_details(crash, detail)

    assert len(calls) == 1
    assert calls[0][1]["severity"] == "error"

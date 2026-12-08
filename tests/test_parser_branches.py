"""Branch-focused tests for the crash report parser."""

from __future__ import annotations

import subprocess
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from crash_report_tui.models import (
    CrashReport,
    CrashType,
    MemoryMapEntry,
    RegisterState,
    SignalInfo,
    StackFrame,
)
from crash_report_tui.parser import (
    CoreDumpParseError,
    Parser,
    _trusted_binary,
    parse_crash_report,
)


@pytest.fixture
def parser() -> Parser:
    """Create a parser instance."""
    return Parser()


def make_crash(
    *,
    pid: int = 123,
    executable: str = "app",
    core_path: Path | None = None,
    crash_type: CrashType = CrashType.COREDUMPCTL,
    executable_path: Path | None = None,
    timestamp: datetime | None = None,
) -> CrashReport:
    """Build a crash report for parser tests."""
    return CrashReport(
        id=f"boot-{pid}",
        pid=pid,
        tid=pid,
        uid=1000,
        gid=1000,
        executable=executable,
        timestamp=timestamp or datetime.now(),
        boot_id="boot-id",
        machine_id="machine-id",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
        crash_type=crash_type,
        core_path=core_path,
        executable_path=executable_path,
    )


def test_trusted_binary_rejects_unsafe_candidates() -> None:
    """Relative and missing binaries are not trusted."""
    assert _trusted_binary(("relative/sudo", "/does/not/exist")) is None


@pytest.mark.asyncio
async def test_run_success(parser: Parser, monkeypatch: pytest.MonkeyPatch) -> None:
    """_run returns the completed process on success."""
    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(return_value=MagicMock(returncode=0, stdout="ok", stderr="")),
    )

    result = await parser._run(["true"])

    assert result is not None
    assert result.stdout == "ok"


@pytest.mark.asyncio
async def test_run_failure_returns_none(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_run converts process launch failures to None."""
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=OSError("boom")))

    assert await parser._run(["true"]) is None


@pytest.mark.asyncio
async def test_list_crashes_timeout(parser: Parser, monkeypatch: pytest.MonkeyPatch) -> None:
    """A timed-out coredumpctl invocation raises a parse error."""
    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(side_effect=subprocess.TimeoutExpired("coredumpctl", 1)),
    )

    with pytest.raises(CoreDumpParseError, match="timed out"):
        await parser.list_crashes()


@pytest.mark.asyncio
async def test_list_crashes_os_error(parser: Parser, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unexpected launch errors are wrapped in a parse error."""
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=OSError("boom")))

    with pytest.raises(CoreDumpParseError, match="Failed to run coredumpctl"):
        await parser.list_crashes()


@pytest.mark.asyncio
async def test_list_crashes_falls_back_and_handles_empty_output(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed JSON format falls back, and empty output means no crashes."""
    results = [
        MagicMock(returncode=1, stdout="", stderr="bad format"),
        MagicMock(returncode=0, stdout="[]", stderr=""),
    ]
    monkeypatch.setattr(subprocess, "run", MagicMock(side_effect=results))

    assert await parser.list_crashes() == []

    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(return_value=MagicMock(returncode=0, stdout="", stderr="")),
    )

    assert await parser.list_crashes() == []


@pytest.mark.asyncio
async def test_list_crashes_accepts_single_dict_and_skips_bad_entries(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A single object is normalized to a list and malformed entries are skipped."""
    payload = '{"pid": 1, "time": 1, "exe": "/bin/app", "sig": 11}'
    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(return_value=MagicMock(returncode=0, stdout=payload, stderr="")),
    )

    crashes = await parser.list_crashes()

    assert len(crashes) == 1
    assert crashes[0].pid == 1

    payload = '[{"pid": "bad"}, {"pid": 2, "time": 1, "exe": "/bin/app", "sig": 11}]'
    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(return_value=MagicMock(returncode=0, stdout=payload, stderr="")),
    )

    crashes = await parser.list_crashes()

    assert [crash.pid for crash in crashes] == [2]


@pytest.mark.asyncio
async def test_list_crashes_rejects_unexpected_json(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-list JSON values are rejected."""
    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(return_value=MagicMock(returncode=0, stdout='"text"', stderr="")),
    )

    with pytest.raises(CoreDumpParseError, match="Unexpected"):
        await parser.list_crashes()


def test_parse_list_entry_list_cmdline_and_existing_core(
    parser: Parser, tmp_path: Path
) -> None:
    """List command lines and existing core paths are preserved."""
    core = tmp_path / "core.app.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    crash = parser._parse_list_entry(
        {
            "pid": 1,
            "time": 1,
            "exe": "/bin/app",
            "sig": 11,
            "cmdline": ["/bin/app", "--flag"],
            "corefile": str(core),
        }
    )

    assert crash.cmdline == ["/bin/app", "--flag"]
    assert crash.core_path == core


def test_parse_list_entry_malformed_cmdline(parser: Parser) -> None:
    """An unparseable shell command line falls back to whitespace splitting."""
    crash = parser._parse_list_entry(
        {
            "pid": 1,
            "time": 1,
            "exe": "/bin/app",
            "sig": 11,
            "cmdline": '"unterminated',
        }
    )

    assert crash.cmdline == ['"unterminated']


@pytest.mark.asyncio
async def test_load_crash_details_non_coredump(parser: Parser) -> None:
    """Non-coredumpctl reports are returned unchanged."""
    crash = make_crash(crash_type=CrashType.CORE_FILE)

    assert await parser.load_crash_details(crash) is crash


@pytest.mark.asyncio
async def test_load_details_uses_eu_stack_and_sets_data(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detailed loading fills frames, registers, maps, and removes the temp core."""
    core = tmp_path / "core.app.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    exe = tmp_path / "missing-exe"
    crash = make_crash(executable_path=exe)
    frames = [StackFrame(0, 0x1234, "main", "app", 0x10)]
    registers = RegisterState(registers={"rax": 1})
    maps = [
        MemoryMapEntry(
            start=0x1000,
            end=0x2000,
            permissions="r-xp",
            offset=0,
            device="00:00",
            inode=0,
            pathname="/bin/app",
        )
    ]

    async def fake_info(pid: int) -> str:
        return "PID: 123\n"

    async def fake_extract(pid: int) -> Path:
        return core

    async def fake_gdb(
        core_path: Path, exe_path: Path | None
    ) -> tuple[list[StackFrame], RegisterState | None, list[MemoryMapEntry]]:
        assert exe_path is None
        return [], registers, maps

    async def fake_eu(core_path: Path, exe_path: Path | None) -> list[StackFrame]:
        return frames

    monkeypatch.setattr(parser, "_get_info", fake_info)
    monkeypatch.setattr(parser, "_extract_core", fake_extract)
    monkeypatch.setattr(parser, "_get_gdb_details", fake_gdb)
    monkeypatch.setattr(parser, "_get_stack_eu_stack", fake_eu)
    parser._has_eu_stack = True

    result = await parser._load_coredumpctl_details(crash)

    assert result.stack_frames == frames
    assert result.registers is registers
    assert result.memory_maps == maps
    assert not core.exists()


@pytest.mark.asyncio
async def test_load_details_falls_back_to_gdb_frames(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """gdb frames are used when no info or eu-stack frames are available."""
    core = tmp_path / "core.app.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    frames = [StackFrame(0, 0x1234, "main", "app", 0x10)]

    async def fake_info(pid: int) -> str | None:
        return None

    async def fake_extract(pid: int) -> Path:
        return core

    async def fake_gdb(
        core_path: Path, exe_path: Path | None
    ) -> tuple[list[StackFrame], RegisterState | None, list[MemoryMapEntry]]:
        return frames, None, []

    monkeypatch.setattr(parser, "_get_info", fake_info)
    monkeypatch.setattr(parser, "_extract_core", fake_extract)
    monkeypatch.setattr(parser, "_get_gdb_details", fake_gdb)
    parser._has_eu_stack = False

    result = await parser._load_coredumpctl_details(make_crash())

    assert result.stack_frames == frames


@pytest.mark.asyncio
async def test_load_details_without_core(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing extracted cores leave the report unchanged."""
    crash = make_crash()

    async def fake_info(pid: int) -> str | None:
        return None

    async def fake_extract(pid: int) -> None:
        return None

    monkeypatch.setattr(parser, "_get_info", fake_info)
    monkeypatch.setattr(parser, "_extract_core", fake_extract)

    assert await parser._load_coredumpctl_details(crash) is crash


@pytest.mark.asyncio
async def test_get_info_and_crash_scoped_info(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Info lookups handle failures and fall back to the PID-only lookup."""

    async def fake_none(cmd: list[str], timeout: float = 30) -> None:
        return None

    monkeypatch.setattr(parser, "_run", fake_none)
    assert await parser._get_info(1) is None

    async def fake_ok(cmd: list[str], timeout: float = 30) -> MagicMock:
        return MagicMock(returncode=0, stdout="info")

    monkeypatch.setattr(parser, "_run", fake_ok)
    assert await parser._get_info(1) == "info"

    crash = make_crash()
    assert await parser._get_info_for_crash(crash) == "info"

    async def fake_empty(cmd: list[str], timeout: float = 30) -> MagicMock:
        return MagicMock(returncode=0, stdout="")

    async def fake_fallback(pid: int) -> str:
        return "fallback"

    monkeypatch.setattr(parser, "_run", fake_empty)
    monkeypatch.setattr(parser, "_get_info", fake_fallback)
    assert await parser._get_info_for_crash(crash) == "fallback"


def test_is_safe_core_path_rejects_missing(parser: Parser) -> None:
    """A path that disappears during validation is rejected."""
    assert not parser._is_safe_core_path(parser.coredump_dir / "core.missing")


@pytest.mark.asyncio
async def test_get_storage_path_info_failures(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing info or no safe storage paths return None."""
    crash = make_crash()

    async def fake_info(crash: CrashReport) -> None:
        return None

    monkeypatch.setattr(parser, "_get_info_for_crash", fake_info)
    assert await parser.get_storage_path(crash) is None

    async def fake_empty_info(crash: CrashReport) -> str:
        return "PID: 123\n"

    monkeypatch.setattr(parser, "_get_info_for_crash", fake_empty_info)
    assert await parser.get_storage_path(crash) is None


@pytest.mark.asyncio
async def test_get_storage_path_picks_closest_timestamp(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multiple storage entries select the one nearest the crash timestamp."""
    parser.coredump_dir = tmp_path
    older = tmp_path / "core.app.1000.boot.123.1796328174000000.zst"
    newer = tmp_path / "core.app.1000.boot.123.1796328175000000.zst"
    older.write_bytes(b"old")
    newer.write_bytes(b"new")
    crash = make_crash(timestamp=datetime.fromtimestamp(1796328175))

    async def fake_info(crash: CrashReport) -> str:
        return f"Storage: {older} (present)\nStorage: {newer} (present)\n"

    monkeypatch.setattr(parser, "_get_info_for_crash", fake_info)

    assert await parser.get_storage_path(crash) == newer


@pytest.mark.asyncio
async def test_get_storage_path_single_entry(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A single safe storage entry is returned directly."""
    parser.coredump_dir = tmp_path
    core = tmp_path / "core.app.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")

    async def fake_info(crash: CrashReport) -> str:
        return f"Storage: {core} (present)\n"

    monkeypatch.setattr(parser, "_get_info_for_crash", fake_info)

    assert await parser.get_storage_path(make_crash()) == core


@pytest.mark.asyncio
async def test_delete_missing_and_oserror(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing paths and unlink errors are reported per crash."""
    crash = make_crash()
    other = make_crash(pid=456)

    async def fake_storage(crash: CrashReport) -> Path | None:
        return None

    monkeypatch.setattr(parser, "get_storage_path", fake_storage)
    result = await parser.delete_crashes([crash])
    assert result.failed == [(crash, "Could not locate the core file")]

    core = tmp_path / "core.app.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")

    async def fake_existing(crash: CrashReport) -> Path | None:
        return core

    def fail_unlink(self: Path, missing_ok: bool = False) -> None:
        raise OSError("disk error")

    monkeypatch.setattr(parser, "get_storage_path", fake_existing)
    monkeypatch.setattr(Path, "unlink", fail_unlink)
    result = await parser.delete_crashes([other])
    assert result.failed == [(other, "disk error")]


@pytest.mark.asyncio
async def test_delete_passwordless_success_and_password_failure(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Passwordless success deletes pending entries; password failures do not."""
    core = tmp_path / "core.app.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    crash = make_crash()

    def deny_unlink(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError("root-owned")

    async def fake_ok(paths: list[Path], *, password: bytearray | None) -> tuple[bool, str]:
        return True, ""

    monkeypatch.setattr(Path, "unlink", deny_unlink)
    monkeypatch.setattr(parser, "_sudo_rm", fake_ok)

    async def fake_storage(crash: CrashReport) -> Path:
        return core

    monkeypatch.setattr(parser, "get_storage_path", fake_storage)
    result = await parser.delete_crashes([crash])
    assert result.deleted == [crash]

    async def fake_fail(paths: list[Path], *, password: bytearray | None) -> tuple[bool, str]:
        return False, "denied"

    monkeypatch.setattr(parser, "_sudo_rm", fake_fail)
    result = await parser.delete_crashes([crash], sudo_password=bytearray(b"pw"))
    assert result.failed == [(crash, "denied")]


@pytest.mark.asyncio
async def test_sudo_rm_edge_cases(parser: Parser, monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty paths and missing trusted binaries are rejected cleanly."""
    assert await parser._sudo_rm([], password=None) == (True, "")

    parser.sudo_path = None
    assert not (await parser._sudo_rm([Path("/tmp/core")], password=None))[0]

    parser.sudo_path = "/usr/bin/sudo"
    parser.rm_path = None
    assert not (await parser._sudo_rm([Path("/tmp/core")], password=None))[0]


@pytest.mark.asyncio
async def test_sudo_rm_passwordless_success_and_failures(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """sudo errors, non-zero exits, and stderr output are handled."""
    parser.sudo_path = "/usr/bin/sudo"
    parser.rm_path = "/usr/bin/rm"

    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(return_value=MagicMock(returncode=0, stdout=b"", stderr=b"")),
    )
    assert await parser._sudo_rm([Path("/tmp/core")], password=None) == (True, "")

    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(side_effect=OSError("cannot execute")),
    )
    ok, error = await parser._sudo_rm([Path("/tmp/core")], password=None)
    assert not ok
    assert "cannot execute" in error

    monkeypatch.setattr(
        subprocess,
        "run",
        MagicMock(return_value=MagicMock(returncode=1, stdout=b"", stderr=b"denied")),
    )
    ok, error = await parser._sudo_rm([Path("/tmp/core")], password=None)
    assert not ok
    assert error == "denied"


def test_sudo_environment_includes_locale(monkeypatch: pytest.MonkeyPatch) -> None:
    """Locale variables are forwarded to sudo but PATH remains minimal."""
    monkeypatch.setenv("LANG", "C.UTF-8")
    monkeypatch.setenv("LC_ALL", "C.UTF-8")
    monkeypatch.setenv("LC_CTYPE", "C.UTF-8")

    env = Parser._sudo_environment()

    assert env["PATH"] == "/usr/bin:/bin"
    assert env["LANG"] == "C.UTF-8"
    assert env["LC_ALL"] == "C.UTF-8"
    assert env["LC_CTYPE"] == "C.UTF-8"


def test_apply_info_malformed_command_line(parser: Parser) -> None:
    """Unparseable command lines fall back to whitespace splitting."""
    crash = make_crash()
    parser._apply_info(crash, 'Command Line: "unterminated\n')

    assert crash.cmdline == ['"unterminated']


def test_parse_info_stack_additional_formats(parser: Parser) -> None:
    """Module-only and bare-function info stack formats are parsed."""
    info = """#0 0x1234 func (module.so)
#1 0x5678 bare_function
#2 0x9abc n/a (module.so + 0x10)"""

    frames = parser._parse_info_stack(info)

    assert frames[0].function == "func"
    assert frames[0].module == "module.so"
    assert frames[1].function == "bare_function"
    assert frames[2].function == "??"


@pytest.mark.asyncio
async def test_extract_core_success_and_failure(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Extraction returns a non-empty dumped core and cleans up failures."""

    async def fake_run(cmd: list[str], timeout: float = 30) -> MagicMock:
        output = next(arg for arg in cmd if arg.startswith("--output="))
        Path(output.split("=", 1)[1]).write_bytes(b"core data")
        return MagicMock(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(parser, "_run", fake_run)
    path = await parser._extract_core(123)
    assert path is not None
    assert path.exists()
    path.unlink()

    async def fake_none(cmd: list[str], timeout: float = 30) -> None:
        return None

    monkeypatch.setattr(parser, "_run", fake_none)
    assert await parser._extract_core(123) is None


@pytest.mark.asyncio
async def test_get_stack_eu_stack_paths(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """eu-stack receives the executable path and handles empty output."""
    exe = tmp_path / "app"
    exe.write_bytes(b"binary")
    core = tmp_path / "core"

    async def fake_ok(cmd: list[str], timeout: float = 30) -> MagicMock:
        assert "-e" in cmd
        return MagicMock(stdout="#0 0x1234 main - app\n")

    monkeypatch.setattr(parser, "_run", fake_ok)
    frames = await parser._get_stack_eu_stack(core, exe)
    assert frames[0].function == "main"

    async def fake_none(cmd: list[str], timeout: float = 30) -> None:
        return None

    monkeypatch.setattr(parser, "_run", fake_none)
    assert await parser._get_stack_eu_stack(core, None) == []


def test_parse_eu_stack_additional_formats(parser: Parser) -> None:
    """Modern lines without modules and invalid lines are handled."""
    output = """#0 0x1234 func
#1 0x5678 n/a
not a stack frame"""

    frames = parser._parse_eu_stack_output(output)

    assert len(frames) == 2
    assert frames[0].frame_number == 0
    assert frames[0].function == "func"
    assert frames[1].function == "??"


@pytest.mark.asyncio
async def test_get_gdb_details_disabled_and_empty(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing gdb and empty gdb output return empty detail sets."""
    core = tmp_path / "core"
    parser._has_gdb = False
    assert await parser._get_gdb_details(core, None) == ([], None, [])

    parser._has_gdb = True

    async def fake_none(cmd: list[str], timeout: float = 60) -> None:
        return None

    monkeypatch.setattr(parser, "_run", fake_none)
    assert await parser._get_gdb_details(core, None) == ([], None, [])


@pytest.mark.asyncio
async def test_get_gdb_details_with_markers(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """gdb output is split into frames, registers, and memory maps."""
    exe = tmp_path / "app"
    exe.write_bytes(b"binary")
    core = tmp_path / "core"
    output = (
        "#0  0x0000000000001234 in main () at main.c:7\n"
        "__CRASH_TUI_REGISTERS__\n"
        "rax            0x1                 1\n"
        "__CRASH_TUI_MAPS__\n"
        "0x1000 0x2000 0x1000 0x0 /bin/app\n"
    )

    async def fake_run(cmd: list[str], timeout: float = 60) -> MagicMock:
        assert str(exe) in cmd
        return MagicMock(stdout=output)

    monkeypatch.setattr(parser, "_run", fake_run)
    parser._has_gdb = True

    frames, registers, maps = await parser._get_gdb_details(core, exe)

    assert frames[0].function == "main"
    assert registers is not None
    assert registers.get("rax") == 1
    assert maps[0].pathname == "/bin/app"


@pytest.mark.asyncio
async def test_get_gdb_details_without_markers(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """gdb output without markers is treated as backtrace-only text."""
    core = tmp_path / "core"

    async def fake_run(cmd: list[str], timeout: float = 60) -> MagicMock:
        assert "-c" in cmd
        return MagicMock(stdout="#0  0x0000000000001234 in main ()\n")

    monkeypatch.setattr(parser, "_run", fake_run)
    parser._has_gdb = True

    frames, registers, maps = await parser._get_gdb_details(core, None)

    assert frames[0].function == "main"
    assert registers is None
    assert maps == []


def test_parse_gdb_helpers_empty_input(parser: Parser) -> None:
    """Invalid gdb lines are ignored and empty register output returns None."""
    assert parser._parse_gdb_bt_output("not a frame") == []
    assert parser._parse_gdb_registers("not a register") is None
    assert parser._parse_gdb_memory_maps("not a mapping") == []


def test_parse_memory_maps_ignores_invalid_lines(parser: Parser) -> None:
    """Invalid proc-style map lines are skipped."""
    assert parser._parse_memory_maps("not a mapping") == []


@pytest.mark.asyncio
async def test_parse_crash_report_by_pid(monkeypatch: pytest.MonkeyPatch) -> None:
    """The convenience helper loads details for a matching PID."""
    crash = make_crash(pid=42)

    async def fake_list(self: Parser) -> list[CrashReport]:
        return [crash]

    async def fake_load(self: Parser, report: CrashReport) -> CrashReport:
        report.executable = "loaded"
        return report

    monkeypatch.setattr(Parser, "list_crashes", fake_list)
    monkeypatch.setattr(Parser, "load_crash_details", fake_load)

    loaded = await parse_crash_report(42)
    assert loaded is crash
    assert crash.executable == "loaded"
    assert await parse_crash_report(99) is None

"""Tests for crash report parser."""

from __future__ import annotations

import json
import subprocess
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from crash_report_tui.models import CrashReport, CrashType, SignalInfo
from crash_report_tui.parser import Parser


@pytest.fixture
def sample_coredumpctl_list() -> list[dict]:
    """Sample coredumpctl list JSON output."""
    return [
        {
            "PID": 12345,
            "TID": 12345,
            "UID": 1000,
            "GID": 1000,
            "SIGNAL": 11,
            "TIME": 1699900000000000,
            "EXE": "/usr/bin/myapp",
            "CMDLINE": "/usr/bin/myapp --arg1 value1",
            "CORE": "/var/lib/systemd/coredump/core.myapp.1000.1699900000000000.12345.zst",
            "BOOT_ID": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
            "MACHINE_ID": "m1m2m3m4m5m6m7m8m9m0m1m2m3m4m5m6",
            "UNIT": "myapp.service",
            "CGROUP": "/user.slice/user-1000.slice/session-1.scope",
        },
        {
            "PID": 67890,
            "TID": 67890,
            "UID": 0,
            "GID": 0,
            "SIGNAL": 6,
            "TIME": 1699901000000000,
            "EXE": "/usr/sbin/nginx",
            "CMDLINE": "nginx: master process /usr/sbin/nginx",
            "CORE": "/var/lib/systemd/coredump/core.nginx.0.1699901000000000.67890.zst",
            "BOOT_ID": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
            "MACHINE_ID": "m1m2m3m4m5m6m7m8m9m0m1m2m3m4m5m6",
            "UNIT": "nginx.service",
            "CGROUP": "/system.slice/nginx.service",
        },
    ]


@pytest.fixture
def parser() -> Parser:
    """Create a parser instance."""
    return Parser()


def test_signal_info_from_number() -> None:
    """Test SignalInfo creation from signal number."""
    sig = SignalInfo.from_signal_number(11)
    assert sig.number == 11
    assert sig.name == "SIGSEGV"
    assert "Segmentation fault" in sig.description

    sig = SignalInfo.from_signal_number(6)
    assert sig.number == 6
    assert sig.name == "SIGABRT"
    assert "Abort" in sig.description


def test_parse_list_entry(parser: Parser, sample_coredumpctl_list: list[dict]) -> None:
    """Test parsing a single list entry."""
    entry = sample_coredumpctl_list[0]
    crash = parser._parse_list_entry(entry)

    assert isinstance(crash, CrashReport)
    assert crash.pid == 12345
    assert crash.tid == 12345
    assert crash.uid == 1000
    assert crash.gid == 1000
    assert crash.signal.number == 11
    assert crash.signal.name == "SIGSEGV"
    assert crash.executable == "myapp"
    assert crash.executable_path is not None
    assert crash.boot_id == "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
    assert crash.machine_id == "m1m2m3m4m5m6m7m8m9m0m1m2m3m4m5m6"
    assert crash.cmdline == ["/usr/bin/myapp", "--arg1", "value1"]
    assert crash.systemd_unit == "myapp.service"
    assert crash.cgroup == "/user.slice/user-1000.slice/session-1.scope"
    assert crash.crash_type == CrashType.COREDUMPCTL


def test_parse_list_entry_minimal(parser: Parser) -> None:
    """Test parsing entry with minimal fields."""
    entry = {
        "PID": 999,
        "TIME": 1699900000000000,
        "EXE": "/bin/test",
        "SIGNAL": 11,
    }
    crash = parser._parse_list_entry(entry)

    assert crash.pid == 999
    assert crash.executable == "test"
    assert crash.signal.number == 11
    assert crash.boot_id == ""
    assert crash.machine_id == ""
    assert crash.cmdline == []


@pytest.mark.asyncio
async def test_list_crashes_success(parser: Parser, sample_coredumpctl_list: list[dict]) -> None:
    """Test successful crash listing."""
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            stdout=json.dumps(sample_coredumpctl_list),
            stderr="",
            returncode=0,
        )

        crashes = await parser.list_crashes()

        assert len(crashes) == 2
        assert crashes[0].pid == 12345
        assert crashes[1].pid == 67890


@pytest.mark.asyncio
async def test_list_crashes_coredumpctl_not_found(parser: Parser) -> None:
    """Test crash listing when coredumpctl not found."""
    with patch("subprocess.run", side_effect=FileNotFoundError()):
        with pytest.raises(Exception) as exc_info:
            await parser.list_crashes()
        assert "coredumpctl not found" in str(exc_info.value)


@pytest.mark.asyncio
async def test_list_crashes_json_decode_error(parser: Parser) -> None:
    """Test crash listing with invalid JSON."""
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            stdout="not valid json",
            stderr="",
            returncode=0,
        )

        with pytest.raises(Exception) as exc_info:
            await parser.list_crashes()
        assert "Failed to parse coredumpctl JSON" in str(exc_info.value)


@pytest.mark.asyncio
async def test_list_crashes_hides_missing_cores(parser: Parser) -> None:
    """Entries whose core file was deleted are hidden from the list."""
    entries = [
        {
            "pid": 1,
            "time": 1699900000000000,
            "sig": 11,
            "exe": "/bin/present",
            "corefile": "present",
        },
        {
            "pid": 2,
            "time": 1699900000000001,
            "sig": 11,
            "exe": "/bin/missing",
            "corefile": "missing",
        },
    ]
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = MagicMock(
            stdout=json.dumps(entries),
            stderr="",
            returncode=0,
        )

        crashes = await parser.list_crashes()

    assert [crash.pid for crash in crashes] == [1]


def test_parse_storage_paths(parser: Parser) -> None:
    """Storage entries are extracted without their present/missing suffix."""
    info = """       Storage: /var/lib/systemd/coredump/core.foo.1000.boot.1.2.zst (present)
       Storage: /var/lib/systemd/coredump/core.bar.1000.boot.2.3.zst (missing)
       Storage: n/a
    """

    paths = parser._parse_storage_paths(info)

    assert paths == [
        Path("/var/lib/systemd/coredump/core.foo.1000.boot.1.2.zst"),
        Path("/var/lib/systemd/coredump/core.bar.1000.boot.2.3.zst"),
    ]


@pytest.mark.asyncio
async def test_get_storage_path_only_accepts_core_directory(tmp_path: Path) -> None:
    """Core paths outside the configured coredump directory are rejected."""
    core_dir = tmp_path / "coredump"
    core_dir.mkdir()
    core = core_dir / "core.foo.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    outside = tmp_path / "outside"
    outside.write_bytes(b"not a core")
    link = core_dir / "core.link"
    link.symlink_to(outside)
    symlink_dir = tmp_path / "sneaky"
    symlink_dir.symlink_to(core_dir)

    parser = Parser(coredump_dir=core_dir)
    crash = CrashReport(
        id="x",
        pid=123,
        tid=123,
        uid=1000,
        gid=1000,
        executable="foo",
        timestamp=datetime.now(),
        boot_id="boot",
        machine_id="machine",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
        core_path=core,
    )

    assert await parser.get_storage_path(crash) == core

    crash.core_path = outside
    assert await parser.get_storage_path(crash) is None

    crash.core_path = link
    assert await parser.get_storage_path(crash) is None

    crash.core_path = symlink_dir / core.name
    assert await parser.get_storage_path(crash) is None


def test_core_timestamp_usec(parser: Parser) -> None:
    """The timestamp is read from a systemd core file name."""
    path = Path("/tmp/core.foo.1000.boot.123.1796328174000000.zst")
    assert parser._core_timestamp_usec(path) == 1796328174000000
    assert parser._core_timestamp_usec(Path("/tmp/core.foo")) is None


@pytest.mark.asyncio
async def test_delete_crashes_direct(parser: Parser, tmp_path: Path) -> None:
    """A writable core file is removed without sudo."""
    parser.coredump_dir = tmp_path
    core = tmp_path / "core.foo.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    crash = CrashReport(
        id="x",
        pid=123,
        tid=123,
        uid=1000,
        gid=1000,
        executable="foo",
        timestamp=datetime.now(),
        boot_id="boot",
        machine_id="machine",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
        core_path=core,
    )

    result = await parser.delete_crashes([crash])

    assert result.deleted == [crash]
    assert result.failed == []
    assert not result.needs_password
    assert not core.exists()


@pytest.mark.asyncio
async def test_delete_crashes_requires_password(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Root-owned cores request a password after passwordless sudo fails."""
    parser.coredump_dir = tmp_path
    core = tmp_path / "core.foo.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    crash = CrashReport(
        id="x",
        pid=123,
        tid=123,
        uid=1000,
        gid=1000,
        executable="foo",
        timestamp=datetime.now(),
        boot_id="boot",
        machine_id="machine",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
        core_path=core,
    )

    def deny_unlink(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError("root-owned")

    async def fake_sudo(
        paths: list[Path], *, password: bytearray | None
    ) -> tuple[bool, str]:
        return False, "sudo: a password is required"

    monkeypatch.setattr(Path, "unlink", deny_unlink)
    monkeypatch.setattr(parser, "_sudo_rm", fake_sudo)

    result = await parser.delete_crashes([crash])

    assert result.deleted == []
    assert result.needs_password
    assert len(result.failed) == 1


@pytest.mark.asyncio
async def test_delete_crashes_with_password(
    parser: Parser, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Supplying a sudo password deletes the pending core files."""
    parser.coredump_dir = tmp_path
    core = tmp_path / "core.foo.1000.boot.123.1796328174000000.zst"
    core.write_bytes(b"core")
    crash = CrashReport(
        id="x",
        pid=123,
        tid=123,
        uid=1000,
        gid=1000,
        executable="foo",
        timestamp=datetime.now(),
        boot_id="boot",
        machine_id="machine",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
        core_path=core,
    )

    def deny_unlink(self: Path, missing_ok: bool = False) -> None:
        raise PermissionError("root-owned")

    async def fake_sudo(
        paths: list[Path], *, password: bytearray | None
    ) -> tuple[bool, str]:
        assert password == bytearray(b"secret")
        return True, ""

    monkeypatch.setattr(Path, "unlink", deny_unlink)
    monkeypatch.setattr(parser, "_sudo_rm", fake_sudo)

    result = await parser.delete_crashes([crash], sudo_password=bytearray(b"secret"))

    assert result.deleted == [crash]
    assert result.failed == []
    assert not result.needs_password


@pytest.mark.asyncio
async def test_sudo_rm_keeps_password_off_command_line(
    parser: Parser, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sudo password is passed through stdin, never argv."""
    captured: dict[str, object] = {}

    def fake_run(args: list[str], **kwargs: object) -> MagicMock:
        input_data = kwargs.get("input")
        captured["args"] = args
        captured["env"] = kwargs.get("env")
        captured["input_object"] = input_data
        captured["input"] = (
            bytes(input_data) if isinstance(input_data, bytearray) else input_data
        )
        return MagicMock(returncode=0, stdout=b"", stderr=b"")

    parser.sudo_path = "/usr/bin/sudo"
    monkeypatch.setattr(subprocess, "run", fake_run)

    ok, error = await parser._sudo_rm(
        [Path("/tmp/core.test")], password=bytearray(b"secret")
    )

    assert ok
    assert error == ""
    assert captured["args"][0] == "/usr/bin/sudo"
    assert "secret" not in captured["args"]
    assert captured["input"] == b"secret\n"
    assert captured["input_object"] == bytearray(b"\x00" * 7)
    assert captured["env"]["PATH"] == "/usr/bin:/bin"
    assert "-S" in captured["args"]


@pytest.mark.asyncio
async def test_sudo_rm_rejects_newline_password(parser: Parser) -> None:
    """A password containing a newline is rejected before sudo is invoked."""
    parser.sudo_path = "/usr/bin/sudo"

    ok, error = await parser._sudo_rm(
        [Path("/tmp/core.test")], password=bytearray(b"bad\npassword")
    )

    assert not ok
    assert error == "Invalid sudo password"


def test_parse_eu_stack_output(parser: Parser) -> None:
    """Test parsing eu-stack output."""
    output = """0x7f1234567890 main+0x42 (/usr/bin/myapp)
0x7f12345678a0 __libc_start_main+0x123 (/usr/lib/libc.so.6)
0x7f12345678b0 _start+0x2e (/usr/bin/myapp)"""

    frames = parser._parse_eu_stack_output(output)

    assert len(frames) == 3
    assert frames[0].frame_number == 0
    assert frames[0].address == 0x7f1234567890
    assert frames[0].function == "main"
    assert frames[0].module == "myapp"
    assert frames[0].offset == 0x42

    assert frames[1].function == "__libc_start_main"
    assert frames[1].module == "libc.so.6"

    assert frames[2].function == "_start"
    assert frames[2].module == "myapp"


def test_parse_eu_stack_output_unknown_function(parser: Parser) -> None:
    """Test parsing eu-stack with unknown functions."""
    output = "0x7f1234567890 ??+0x0 (/usr/lib/libmystery.so)"

    frames = parser._parse_eu_stack_output(output)

    assert len(frames) == 1
    assert frames[0].function == "??"


def test_parse_gdb_bt_output(parser: Parser) -> None:
    """Test parsing gdb backtrace output."""
    output = """#0  0x00007f1234567890 in main () at main.c:42
#1  0x00007f12345678a0 in __libc_start_main () at ../csu/libc-start.c:308
#2  0x00007f12345678b0 in _start ()"""

    frames = parser._parse_gdb_bt_output(output)

    assert len(frames) == 3
    assert frames[0].frame_number == 0
    assert frames[0].address == 0x7f1234567890
    assert frames[0].function == "main"
    assert frames[0].source_file == "main.c"
    assert frames[0].source_line == 42

    assert frames[2].function == "_start"
    assert frames[2].source_file is None


def test_parse_registers(parser: Parser) -> None:
    """Test parsing register output."""
    output = """PID: 12345
RAX: 0x0000000000000000
RBX: 0x00007fffffff1234
RCX: 0x0000000000000001
RIP: 0x00007f1234567890
RSP: 0x00007fffffff1000"""

    regs = parser._parse_registers(output)

    assert regs.get("rax") == 0x0
    assert regs.get("rbx") == 0x7fffffff1234
    assert regs.get("rcx") == 0x1
    assert regs.get("rip") == 0x7f1234567890
    assert regs.get("rsp") == 0x7fffffff1000


def test_parse_memory_maps(parser: Parser) -> None:
    """Test parsing memory maps."""
    output = """7f1234567000-7f1234568000 r-xp 00000000 00:00 0 /usr/lib/libc.so.6
7f1234568000-7f1234569000 r--p 00001000 00:00 0 /usr/lib/libc.so.6
7fffffff0000-7fffffff1000 rw-p 00000000 00:00 0 [stack]"""

    maps = parser._parse_memory_maps(output)

    assert len(maps) == 3
    assert maps[0].start == 0x7f1234567000
    assert maps[0].end == 0x7f1234568000
    assert maps[0].permissions == "r-xp"
    assert maps[0].pathname == "/usr/lib/libc.so.6"

    assert maps[2].pathname == "[stack]"
    assert maps[2].permissions == "rw-p"


def test_crash_report_properties() -> None:
    """Test CrashReport computed properties."""
    crash = CrashReport(
        id="test-id-12345",
        pid=12345,
        tid=12345,
        uid=1000,
        gid=1000,
        executable="test",
        timestamp=datetime.now(),
        boot_id="boot123",
        machine_id="machine123",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
    )

    assert crash.short_id == "test-id-"
    assert crash.display_name == "test (PID 12345)"
    assert "ago" in crash.time_ago
    assert crash.get_top_frames(10) == []
    assert not crash.has_symbols()

    summary = crash.to_summary_dict()
    assert summary["id"] == "test-id-"
    assert summary["pid"] == 12345
    assert summary["executable"] == "test"
    assert summary["signal"] == "SIGSEGV"
    assert summary["frames"] == 0
    assert summary["has_symbols"] is False

def test_parse_list_entry_real_json(parser: Parser) -> None:
    """Parse the lowercase JSON emitted by `coredumpctl list --json=short`."""
    entry = {
        "time": 1796328174327059,
        "pid": 565964,
        "uid": 1000,
        "gid": 1000,
        "sig": 4,
        "corefile": "present",
        "exe": "/home/revenant/koboldCcp/koboldcpp-linux-x64-nocuda",
        "size": 68280,
    }

    crash = parser._parse_list_entry(entry)

    assert crash.pid == 565964
    assert crash.uid == 1000
    assert crash.gid == 1000
    assert crash.executable == "koboldcpp-linux-x64-nocuda"
    assert crash.signal.name == "SIGILL"
    assert crash.timestamp.year == 2026
    assert crash.core_path is None
    assert crash.id == "565964-1796328174327059"


def test_parse_eu_stack_real_format(parser: Parser) -> None:
    """Parse the output of `eu-stack --core=... -m`."""
    output = """PID 565964 - core
TID 565964:
#0  0x00007fb9677d3d0c __pthread_kill_implementation - libc.so.6
#1  0x00007fb967778e8e raise - libc.so.6
#2  0x0000563db58a900f - koboldcpp-linux-x64-nocuda"""

    frames = parser._parse_eu_stack_output(output)

    assert len(frames) == 3
    assert frames[0].frame_number == 0
    assert frames[0].address == 0x7FB9677D3D0C
    assert frames[0].function == "__pthread_kill_implementation"
    assert frames[0].module == "libc.so.6"
    assert frames[1].function == "raise"
    assert frames[2].function == "??"
    assert frames[2].module == "koboldcpp-linux-x64-nocuda"


def test_parse_gdb_bt_real_format(parser: Parser) -> None:
    """Parse gdb bt output including a duplicated preamble frame."""
    output = """#0  0x00007fb9677d3d0c in __pthread_kill_implementation () from /lib64/libc.so.6
#0  0x00007fb9677d3d0c in __pthread_kill_implementation () from /lib64/libc.so.6
#1  0x00007fb967778e8e in raise () from /lib64/libc.so.6
#2  0x0000563db58a900f in ?? ()"""

    frames = parser._parse_gdb_bt_output(output)

    assert len(frames) == 3
    assert frames[0].frame_number == 0
    assert frames[0].function == "__pthread_kill_implementation"
    assert frames[0].module == "libc.so.6"
    assert frames[2].function == "??"
    assert frames[2].module == "??"


def test_parse_gdb_registers(parser: Parser) -> None:
    """Parse gdb `info registers` output."""
    output = """rax            0x0                 0
rbx            0x8a2cc             565964
rip            0x7fb9677d3d0c      0x7fb9677d3d0c <__pthread_kill_implementation+268>
eflags         0x246               [ PF ZF IF ]
cs             0x33                51"""

    registers = parser._parse_gdb_registers(output)

    assert registers is not None
    assert registers.get("rax") == 0
    assert registers.get("rbx") == 0x8A2CC
    assert registers.get("rip") == 0x7FB9677D3D0C
    assert registers.get("eflags") == 0x246
    assert registers.get("cs") == 0x33


def test_parse_gdb_memory_maps(parser: Parser) -> None:
    """Parse gdb `info proc mappings` output."""
    output = """Mapped address spaces:

Start Addr         End Addr           Size               Offset             File 
0x0000563db58a5000 0x0000563db58a7000 0x2000             0x0                /home/revenant/app
0x00007fb96798d000 0x00007fb96798f000 0x2000             0x0"""

    maps = parser._parse_gdb_memory_maps(output)

    assert len(maps) == 2
    assert maps[0].start == 0x563DB58A5000
    assert maps[0].end == 0x563DB58A7000
    assert maps[0].pathname == "/home/revenant/app"
    assert maps[1].pathname == "[anonymous]"


def test_parse_info_stack(parser: Parser) -> None:
    """Parse the stack trace embedded in coredumpctl info."""
    info = """           PID: 565964 (koboldcpp-linux)
       Message: Process 565964 (koboldcpp-linux) of user 1000 dumped core.
                
                Stack trace of thread 565964:
                #0  0x00007fb9677d3d0c __pthread_kill_implementation (libc.so.6 + 0x74d0c)
                #1  0x00007fb967778e8e raise (libc.so.6 + 0x19e8e)
                #2  0x0000563db58a900f n/a (koboldcpp-linux-x64-nocuda + 0x400f)"""

    frames = parser._parse_info_stack(info)

    assert len(frames) == 3
    assert frames[0].function == "__pthread_kill_implementation"
    assert frames[0].module == "libc.so.6"
    assert frames[0].offset == 0x74D0C
    assert frames[2].function == "??"
    assert frames[2].module == "koboldcpp-linux-x64-nocuda"
    assert frames[2].offset == 0x400F


def test_apply_info_metadata(parser: Parser) -> None:
    """Enrich a crash report from coredumpctl info output."""
    crash = CrashReport(
        id="x",
        pid=565964,
        tid=565964,
        uid=1000,
        gid=1000,
        executable="old",
        timestamp=datetime.now(),
        boot_id="",
        machine_id="",
        signal=SignalInfo(number=4, name="SIGILL", description="Illegal instruction"),
    )
    info = """           PID: 565964 (koboldcpp-linux)
  Command Line: ./app --foo "bar baz"
    Executable: /home/revenant/app
 Control Group: /user.slice/user-1000.slice/app.scope
          Unit: user@1000.service
       Boot ID: 32851d1766884a7b915d5aa2e4b63fbd
    Machine ID: c21efd87284c4befa513379749251022"""

    parser._apply_info(crash, info)

    assert crash.cmdline == ["./app", "--foo", "bar baz"]
    assert crash.executable == "app"
    assert str(crash.executable_path) == "/home/revenant/app"
    assert crash.cgroup == "/user.slice/user-1000.slice/app.scope"
    assert crash.systemd_unit == "user@1000.service"
    assert crash.boot_id == "32851d1766884a7b915d5aa2e4b63fbd"
    assert crash.machine_id == "c21efd87284c4befa513379749251022"

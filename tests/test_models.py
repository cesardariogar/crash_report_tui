"""Tests for crash report models."""

from __future__ import annotations

from datetime import datetime

from crash_report_tui.models import (
    CrashReport,
    CrashType,
    MemoryMapEntry,
    RegisterState,
    SignalInfo,
    StackFrame,
)


def test_signal_info() -> None:
    """Test SignalInfo model."""
    sig = SignalInfo(number=11, name="SIGSEGV", description="Segmentation fault")
    assert sig.number == 11
    assert sig.name == "SIGSEGV"
    assert sig.description == "Segmentation fault"


def test_stack_frame() -> None:
    """Test StackFrame model."""
    frame = StackFrame(
        frame_number=0,
        address=0x7f1234567890,
        function="main",
        module="myapp",
        offset=0x42,
        source_file="main.c",
        source_line=42,
    )

    assert frame.frame_number == 0
    assert frame.address == 0x7f1234567890
    assert frame.function == "main"
    assert frame.module == "myapp"
    assert frame.offset == 0x42
    assert frame.source_file == "main.c"
    assert frame.source_line == 42
    assert frame.address_hex == "0x7f1234567890"
    assert frame.offset_hex == "+0x42"


def test_stack_frame_minimal() -> None:
    """Test StackFrame with minimal fields."""
    frame = StackFrame(
        frame_number=1,
        address=0x7f12345678a0,
        function="??",
        module="??",
        offset=0,
    )

    assert frame.frame_number == 1
    assert frame.source_file is None
    assert frame.source_line is None


def test_register_state() -> None:
    """Test RegisterState model."""
    regs = RegisterState(registers={"rax": 0x123, "rbx": 0x456, "rip": 0x7f1234567890})

    assert regs.get("rax") == 0x123
    assert regs.get("rbx") == 0x456
    assert regs.get("rip") == 0x7f1234567890
    assert regs.get("nonexistent", 999) == 999

    # Test formatting
    assert regs.format_register("rax") == "rax=0x123"
    assert regs.format_register("missing") == "missing=0x0"

    # Test string representation
    str_repr = str(regs)
    assert "rax=0x123" in str_repr
    assert "rbx=0x456" in str_repr
    assert "rip=0x7f1234567890" in str_repr


def test_register_state_empty() -> None:
    """Test empty RegisterState."""
    regs = RegisterState()
    assert str(regs) == "No register data"
    assert regs.get("rax") == 0


def test_memory_map_entry() -> None:
    """Test MemoryMapEntry model."""
    entry = MemoryMapEntry(
        start=0x7f1234567000,
        end=0x7f1234568000,
        permissions="r-xp",
        offset=0x1000,
        device="00:00",
        inode=12345,
        pathname="/usr/lib/libc.so.6",
    )

    assert entry.start == 0x7f1234567000
    assert entry.end == 0x7f1234568000
    assert entry.permissions == "r-xp"
    assert entry.size == 0x1000  # 4KB
    assert entry.start_hex == "0x7f1234567000"
    assert entry.end_hex == "0x7f1234568000"
    assert entry.size_kib == 4.0


def test_memory_map_entry_anonymous() -> None:
    """Test MemoryMapEntry for anonymous mapping."""
    entry = MemoryMapEntry(
        start=0x7fffffff0000,
        end=0x7fffffff1000,
        permissions="rw-p",
        offset=0,
        device="00:00",
        inode=0,
        pathname="[stack]",
    )

    assert entry.pathname == "[stack]"
    assert entry.size_kib == 4.0


def test_crash_report() -> None:
    """Test CrashReport model."""
    crash = CrashReport(
        id="a1b2c3d4-12345-1699900000000000",
        pid=12345,
        tid=12345,
        uid=1000,
        gid=1000,
        executable="myapp",
        executable_path=None,
        timestamp=datetime(2023, 11, 13, 12, 0, 0),
        boot_id="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
        machine_id="m1m2m3m4m5m6m7m8m9m0m1m2m3m4m5m6",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segmentation fault"),
        crash_type=CrashType.COREDUMPCTL,
        cmdline=["myapp", "--arg"],
        systemd_unit="myapp.service",
    )

    assert crash.id == "a1b2c3d4-12345-1699900000000000"
    assert crash.pid == 12345
    assert crash.executable == "myapp"
    assert crash.short_id == "a1b2c3d4"
    assert crash.display_name == "myapp (PID 12345)"
    assert crash.signal.name == "SIGSEGV"
    assert crash.time_ago.endswith("ago")
    assert crash.get_top_frames(10) == []
    assert not crash.has_symbols()

    summary = crash.to_summary_dict()
    assert summary["id"] == "a1b2c3d4"
    assert summary["pid"] == 12345
    assert summary["executable"] == "myapp"
    assert summary["signal"] == "SIGSEGV"
    assert summary["frames"] == 0
    assert summary["has_symbols"] is False


def test_crash_report_with_frames() -> None:
    """Test CrashReport with stack frames."""
    frames = [
        StackFrame(0, 0x7f1234567890, "main", "myapp", 0x42),
        StackFrame(1, 0x7f12345678a0, "foo", "myapp", 0x10),
        StackFrame(2, 0x7f12345678b0, "bar", "lib.so", 0x5),
    ]

    crash = CrashReport(
        id="test-123",
        pid=12345,
        tid=12345,
        uid=1000,
        gid=1000,
        executable="myapp",
        timestamp=datetime.now(),
        boot_id="boot",
        machine_id="machine",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
        stack_frames=frames,
    )

    assert crash.has_symbols()
    top = crash.get_top_frames(2)
    assert len(top) == 2
    assert top[0].function == "main"
    assert top[1].function == "foo"


def test_crash_type_enum() -> None:
    """Test CrashType enum."""
    assert CrashType.COREDUMPCTL.value == "coredumpctl"
    assert CrashType.CORE_FILE.value == "core_file"
    assert CrashType.MINIDUMP.value == "minidump"


def test_crash_report_serialization() -> None:
    """Test CrashReport can be serialized."""
    crash = CrashReport(
        id="test-123",
        pid=12345,
        tid=12345,
        uid=1000,
        gid=1000,
        executable="myapp",
        timestamp=datetime.now(),
        boot_id="boot",
        machine_id="machine",
        signal=SignalInfo(number=11, name="SIGSEGV", description="Segfault"),
    )

    # Test dict conversion
    summary = crash.to_summary_dict()
    assert isinstance(summary, dict)
    assert all(isinstance(v, (str, int, bool)) for v in summary.values())
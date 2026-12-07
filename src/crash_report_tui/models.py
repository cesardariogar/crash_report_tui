"""Data models for crash reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel


class CrashType(StrEnum):
    """Type of crash report source."""

    COREDUMPCTL = "coredumpctl"
    CORE_FILE = "core_file"
    MINIDUMP = "minidump"


class SignalInfo(BaseModel):
    """Signal that caused the crash."""

    number: int
    name: str
    description: str

    @classmethod
    def from_signal_number(cls, signum: int) -> SignalInfo:
        """Create SignalInfo from signal number."""
        import signal

        try:
            name = signal.Signals(signum).name
        except ValueError:
            name = f"SIG{signum}"
        descriptions: dict[int, str] = {
            signal.SIGSEGV: "Segmentation fault (invalid memory access)",
            signal.SIGABRT: "Abort signal (assertion failure, explicit abort)",
            signal.SIGFPE: "Floating-point exception",
            signal.SIGILL: "Illegal instruction",
            signal.SIGBUS: "Bus error (misaligned memory access)",
            signal.SIGSYS: "Bad system call",
            signal.SIGTRAP: "Trace/breakpoint trap",
            signal.SIGXCPU: "CPU time limit exceeded",
            signal.SIGXFSZ: "File size limit exceeded",
        }
        return cls(number=signum, name=name, description=descriptions.get(signum, "Unknown signal"))


@dataclass
class StackFrame:
    """Single stack frame from a backtrace."""

    frame_number: int
    address: int
    function: str
    module: str
    offset: int
    source_file: str | None = None
    source_line: int | None = None

    @property
    def address_hex(self) -> str:
        return f"0x{self.address:x}"

    @property
    def offset_hex(self) -> str:
        return f"+0x{self.offset:x}"


@dataclass
class RegisterState:
    """CPU register state at crash time."""

    registers: dict[str, int] = field(default_factory=dict)

    def get(self, name: str, default: int = 0) -> int:
        return self.registers.get(name, default)

    def format_register(self, name: str) -> str:
        value = self.registers.get(name, 0)
        return f"{name}={value:#x}"

    def __str__(self) -> str:
        if not self.registers:
            return "No register data"
        # Common x86_64 registers in order
        common = [
            "rip",
            "rsp",
            "rbp",
            "rax",
            "rbx",
            "rcx",
            "rdx",
            "rsi",
            "rdi",
            "r8",
            "r9",
            "r10",
            "r11",
            "r12",
            "r13",
            "r14",
            "r15",
        ]
        parts = []
        for reg in common:
            if reg in self.registers:
                parts.append(f"{reg}={self.registers[reg]:#x}")
        # Add any remaining
        for reg, val in sorted(self.registers.items()):
            if reg not in common:
                parts.append(f"{reg}={val:#x}")
        return "  ".join(parts)


@dataclass
class MemoryMapEntry:
    """Single memory mapping entry."""

    start: int
    end: int
    permissions: str
    offset: int
    device: str
    inode: int
    pathname: str

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def start_hex(self) -> str:
        return f"0x{self.start:x}"

    @property
    def end_hex(self) -> str:
        return f"0x{self.end:x}"

    @property
    def size_kib(self) -> float:
        return self.size / 1024


@dataclass
class CrashReport:
    """Complete crash report with all parsed data."""

    # Identification (required)
    id: str
    pid: int
    tid: int
    uid: int
    gid: int
    executable: str
    timestamp: datetime
    boot_id: str
    machine_id: str
    signal: SignalInfo

    # Optional identification
    executable_path: Path | None = None

    # Crash details
    crash_type: CrashType = CrashType.COREDUMPCTL
    core_path: Path | None = None

    # Parsed data
    stack_frames: list[StackFrame] = field(default_factory=list)
    registers: RegisterState | None = None
    memory_maps: list[MemoryMapEntry] = field(default_factory=list)

    # Metadata
    cmdline: list[str] = field(default_factory=list)
    environment: dict[str, str] = field(default_factory=dict)
    cgroup: str | None = None
    systemd_unit: str | None = None

    # Raw data for debugging
    raw_coredumpctl_json: dict | None = None

    @property
    def short_id(self) -> str:
        return self.id[:8] if len(self.id) > 8 else self.id

    @property
    def display_name(self) -> str:
        return f"{self.executable} (PID {self.pid})"

    @property
    def time_ago(self) -> str:
        delta = datetime.now() - self.timestamp
        if delta.days > 0:
            return f"{delta.days}d ago"
        hours = delta.seconds // 3600
        if hours > 0:
            return f"{hours}h ago"
        minutes = (delta.seconds % 3600) // 60
        return f"{minutes}m ago"

    def get_top_frames(self, limit: int = 20) -> list[StackFrame]:
        """Get top N stack frames (most recent first)."""
        return self.stack_frames[:limit]

    def has_symbols(self) -> bool:
        """Check if stack frames have symbol information."""
        return any(f.function and f.function != "??" for f in self.stack_frames)

    def to_summary_dict(self) -> dict:
        """Convert to dict for list display."""
        return {
            "id": self.short_id,
            "pid": self.pid,
            "executable": self.executable,
            "signal": self.signal.name,
            "time": self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "time_ago": self.time_ago,
            "frames": len(self.stack_frames),
            "has_symbols": self.has_symbols(),
        }
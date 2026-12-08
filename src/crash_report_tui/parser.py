"""Parse crash reports from coredumpctl and core files."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from crash_report_tui.models import (
    CrashReport,
    CrashType,
    MemoryMapEntry,
    RegisterState,
    SignalInfo,
    StackFrame,
)
from crash_report_tui.utils import wipe_bytearray

_INFO_REGISTERS_MARKER = "__CRASH_TUI_REGISTERS__"
_INFO_MAPS_MARKER = "__CRASH_TUI_MAPS__"

_DEFAULT_COREDUMP_DIR = Path("/var/lib/systemd/coredump")
_SUDO_CANDIDATES = ("/usr/bin/sudo", "/bin/sudo", "/usr/sbin/sudo", "/sbin/sudo")
_RM_CANDIDATES = ("/usr/bin/rm", "/bin/rm")


def _trusted_binary(candidates: tuple[str, ...]) -> str | None:
    """Return the first root-owned, non-writable executable from fixed paths."""
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_absolute():
            continue
        try:
            info = path.stat()
        except OSError:
            continue
        if (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == 0
            and not (info.st_mode & 0o022)
            and os.access(path, os.X_OK)
        ):
            return str(path)
    return None


class CoreDumpParseError(Exception):
    """Raised when parsing a crash report fails."""

    pass


@dataclass
class DeleteResult:
    """Outcome of deleting one or more crash dumps."""

    deleted: list[CrashReport] = field(default_factory=list)
    failed: list[tuple[CrashReport, str]] = field(default_factory=list)
    needs_password: bool = False


class Parser:
    """Parse crash reports from systemd-coredump."""

    def __init__(
        self,
        coredumpctl_path: str = "coredumpctl",
        *,
        coredump_dir: Path | str = _DEFAULT_COREDUMP_DIR,
        sudo_path: str | None = None,
    ) -> None:
        self.coredumpctl_path = coredumpctl_path
        self.coredump_dir = Path(coredump_dir).absolute()
        self.sudo_path = (
            _trusted_binary((sudo_path,))
            if sudo_path
            else _trusted_binary(_SUDO_CANDIDATES)
        )
        self.rm_path = _trusted_binary(_RM_CANDIDATES)
        self._has_eu_stack = shutil.which("eu-stack") is not None
        self._has_gdb = shutil.which("gdb") is not None

    async def _run(
        self, cmd: list[str], timeout: float = 30
    ) -> subprocess.CompletedProcess[str] | None:
        """Run a command in a worker thread so the UI event loop stays responsive."""
        try:
            return await asyncio.to_thread(
                subprocess.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (subprocess.SubprocessError, OSError):
            return None

    async def list_crashes(self) -> list[CrashReport]:
        """List all crashes from coredumpctl."""
        last_error = "unknown error"
        data: Any = None

        for args in (
            ["list", "--json=short"],
            ["list", "--json=pretty"],
        ):
            try:
                result = await asyncio.to_thread(
                    subprocess.run,
                    [self.coredumpctl_path, *args],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
            except subprocess.TimeoutExpired:
                raise CoreDumpParseError("coredumpctl list timed out") from None
            except FileNotFoundError:
                raise CoreDumpParseError("coredumpctl not found in PATH") from None
            except OSError as e:
                raise CoreDumpParseError(f"Failed to run coredumpctl: {e}") from e

            if result.returncode != 0:
                last_error = (result.stderr or result.stdout or "").strip()
                continue

            stdout = result.stdout.strip()
            if not stdout:
                return []

            try:
                data = json.loads(stdout)
            except json.JSONDecodeError as e:
                last_error = str(e)
                continue
            break

        if data is None:
            raise CoreDumpParseError(f"Failed to parse coredumpctl JSON: {last_error}")

        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            raise CoreDumpParseError("Unexpected coredumpctl JSON output")

        crashes = []
        for entry in data:
            try:
                if self._entry_is_missing(entry):
                    continue
                crashes.append(self._parse_list_entry(entry))
            except Exception:
                # Skip malformed entries rather than failing the whole list.
                continue

        return crashes

    @classmethod
    def _entry_is_missing(cls, entry: dict[str, Any]) -> bool:
        """Return True when coredumpctl reports that the core file is gone."""
        corefile = str(cls._field(entry, "corefile", "COREFILE", default="")).strip()
        return corefile.lower() == "missing"

    @staticmethod
    def _field(entry: dict[str, Any], *names: str, default: Any = None) -> Any:
        """Return the first present field, supporting both old and new key casing."""
        for name in names:
            if name in entry and entry[name] is not None:
                return entry[name]
        return default

    def _parse_list_entry(self, entry: dict[str, Any]) -> CrashReport:
        """Parse a single entry from coredumpctl list --json output."""
        pid = int(self._field(entry, "pid", "PID", default=0))
        tid = int(self._field(entry, "tid", "TID", default=pid))
        uid = int(self._field(entry, "uid", "UID", default=0))
        gid = int(self._field(entry, "gid", "GID", default=0))
        signal_num = int(self._field(entry, "sig", "SIGNAL", default=0))
        timestamp_usec = int(self._field(entry, "time", "TIME", default=0))
        executable = str(self._field(entry, "exe", "EXE", default="unknown"))
        boot_id = str(self._field(entry, "boot_id", "BOOT_ID", default=""))
        machine_id = str(self._field(entry, "machine_id", "MACHINE_ID", default=""))
        unit = str(self._field(entry, "unit", "UNIT", default=""))
        cgroup = str(self._field(entry, "cgroup", "CGROUP", default=""))
        corefile = str(self._field(entry, "corefile", "COREFILE", default=""))

        timestamp = (
            datetime.fromtimestamp(timestamp_usec / 1_000_000)
            if timestamp_usec
            else datetime.now()
        )

        crash_id = (
            f"{boot_id[:8]}-{pid}-{timestamp_usec}"
            if boot_id
            else f"{pid}-{timestamp_usec}"
        )

        cmdline_value = self._field(entry, "cmdline", "CMDLINE", default="")
        if isinstance(cmdline_value, list):
            cmdline = [str(part) for part in cmdline_value]
        elif cmdline_value:
            try:
                cmdline = shlex.split(str(cmdline_value))
            except ValueError:
                cmdline = str(cmdline_value).split()
        else:
            cmdline = []

        core_path: Path | None = None
        if corefile and corefile not in ("present", "missing", "n/a", "none", "-"):
            candidate = Path(corefile)
            if candidate.exists():
                core_path = candidate

        return CrashReport(
            id=crash_id,
            pid=pid,
            tid=tid,
            uid=uid,
            gid=gid,
            executable=Path(executable).name if executable != "unknown" else "unknown",
            executable_path=Path(executable) if executable != "unknown" else None,
            timestamp=timestamp,
            boot_id=boot_id,
            machine_id=machine_id,
            signal=SignalInfo.from_signal_number(signal_num),
            crash_type=CrashType.COREDUMPCTL,
            core_path=core_path,
            cmdline=cmdline,
            cgroup=cgroup or None,
            systemd_unit=unit or None,
            raw_coredumpctl_json=entry,
        )

    async def load_crash_details(self, crash: CrashReport) -> CrashReport:
        """Load detailed crash information (stack trace, registers, memory maps)."""
        if crash.crash_type == CrashType.COREDUMPCTL:
            return await self._load_coredumpctl_details(crash)
        return crash

    async def _load_coredumpctl_details(self, crash: CrashReport) -> CrashReport:
        """Load metadata, stack trace, registers and memory maps using coredumpctl."""
        info = await self._get_info(crash.pid)
        if info is not None:
            self._apply_info(crash, info)
            info_frames = self._parse_info_stack(info)
            if info_frames:
                crash.stack_frames = info_frames

        core_path = await self._extract_core(crash.pid)
        if core_path is None:
            return crash

        try:
            exe_path = crash.executable_path
            if exe_path is not None and not exe_path.exists():
                exe_path = None

            gdb_frames, registers, maps = await self._get_gdb_details(core_path, exe_path)

            stack_frames = crash.stack_frames
            if not stack_frames and self._has_eu_stack:
                stack_frames = await self._get_stack_eu_stack(core_path, exe_path)
            if not stack_frames:
                stack_frames = gdb_frames

            if stack_frames:
                crash.stack_frames = stack_frames
            if registers is not None:
                crash.registers = registers
            if maps:
                crash.memory_maps = maps
        finally:
            core_path.unlink(missing_ok=True)

        return crash

    async def _get_info(self, pid: int) -> str | None:
        """Return human-readable coredumpctl info output for a PID."""
        result = await self._run([self.coredumpctl_path, "info", str(pid)], timeout=30)
        if result is None or result.returncode != 0:
            return None
        return result.stdout

    async def _get_info_for_crash(self, crash: CrashReport) -> str | None:
        """Return coredumpctl info narrowed down to the crash's boot and PID."""
        args = ["info"]
        if crash.boot_id:
            args.append(f"_BOOT_ID={crash.boot_id}")
        args.append(str(crash.pid))
        result = await self._run([self.coredumpctl_path, *args], timeout=30)
        if result is not None and result.returncode == 0 and result.stdout.strip():
            return result.stdout
        return await self._get_info(crash.pid)

    def _is_safe_core_path(self, path: Path) -> bool:
        """Return True only for regular core files directly in the core directory."""
        try:
            if path.parent != self.coredump_dir:
                return False
            info = path.lstat()
        except OSError:
            return False
        return stat.S_ISREG(info.st_mode) and path.name.startswith("core.")

    @staticmethod
    def _parse_storage_paths(info: str) -> list[Path]:
        """Extract core file paths from coredumpctl info output."""
        paths: list[Path] = []
        for line in info.splitlines():
            match = re.match(r"^\s*Storage:\s*(.+?)\s*$", line)
            if not match:
                continue
            raw = re.sub(r"\s+\((?:present|missing)\)\s*$", "", match.group(1)).strip()
            if raw and raw not in ("n/a", "none", "-"):
                paths.append(Path(raw))
        return paths

    @staticmethod
    def _core_timestamp_usec(path: Path) -> int | None:
        """Return the timestamp embedded in a systemd core dump filename."""
        for part in reversed(path.name.split(".")):
            if part.isdigit() and len(part) >= 16:
                return int(part)
        return None

    async def get_storage_path(self, crash: CrashReport) -> Path | None:
        """Locate the stored core file that belongs to a crash report."""
        if crash.core_path is not None:
            return crash.core_path if self._is_safe_core_path(crash.core_path) else None

        info = await self._get_info_for_crash(crash)
        if info is None:
            return None

        paths = [
            path for path in self._parse_storage_paths(info) if self._is_safe_core_path(path)
        ]
        if not paths:
            return None
        if len(paths) == 1:
            return paths[0]

        crash_usec = int(crash.timestamp.timestamp() * 1_000_000)
        return min(
            paths,
            key=lambda path: abs(
                (self._core_timestamp_usec(path) or crash_usec) - crash_usec
            ),
        )

    async def delete_crashes(
        self, crashes: list[CrashReport], *, sudo_password: bytearray | None = None
    ) -> DeleteResult:
        """Delete the core files for the given crashes.

        Core files are normally owned by root, so a passwordless sudo or a
        supplied sudo password is used as a fallback.
        """
        result = DeleteResult()
        pending: list[tuple[CrashReport, Path]] = []

        for crash in crashes:
            path = await self.get_storage_path(crash)
            if path is None:
                result.failed.append((crash, "Could not locate the core file"))
                continue
            try:
                path.unlink(missing_ok=True)
            except PermissionError:
                pending.append((crash, path))
            except OSError as exc:
                result.failed.append((crash, str(exc)))
            else:
                result.deleted.append(crash)

        if not pending:
            return result

        paths = [path for _, path in pending]
        if sudo_password is None:
            ok, error = await self._sudo_rm(paths, password=None)
            if ok:
                result.deleted.extend(crash for crash, _ in pending)
            else:
                result.needs_password = True
                result.failed.extend(
                    (crash, error or "Root privileges required")
                    for crash, _ in pending
                )
            return result

        ok, error = await self._sudo_rm(paths, password=sudo_password)
        if ok:
            result.deleted.extend(crash for crash, _ in pending)
        else:
            result.failed.extend(
                (crash, error or "Failed to delete core file") for crash, _ in pending
            )
        return result

    @staticmethod
    def _sudo_environment() -> dict[str, str]:
        """Build a minimal environment for the setuid sudo helper."""
        env = {"PATH": "/usr/bin:/bin"}
        for name in ("LANG", "LC_ALL", "LC_CTYPE"):
            value = os.environ.get(name)
            if value:
                env[name] = value
        return env

    async def _sudo_rm(
        self, paths: list[Path], *, password: bytearray | None
    ) -> tuple[bool, str]:
        """Remove paths with sudo, optionally feeding a password on stdin."""
        if not paths:
            return True, ""
        if self.sudo_path is None:
            return False, "sudo is not installed in a trusted location"
        if self.rm_path is None:
            return False, "rm is not installed in a trusted location"
        if password is not None and (
            not password or b"\n" in password or b"\x00" in password
        ):
            return False, "Invalid sudo password"

        args = [self.sudo_path]
        input_data: bytearray | None = None
        if password is None:
            args.append("-n")
        else:
            args.extend(["-k", "-S", "-p", ""])
            input_data = bytearray(password)
            input_data.extend(b"\n")
        args.extend(["--", self.rm_path, "-f", "--", *(str(path) for path in paths)])

        def run() -> subprocess.CompletedProcess[bytes]:
            return subprocess.run(
                args,
                capture_output=True,
                timeout=60,
                input=input_data,
                env=self._sudo_environment(),
            )

        try:
            completed = await asyncio.to_thread(run)
        except (subprocess.SubprocessError, OSError) as exc:
            return False, str(exc)
        finally:
            if input_data is not None:
                wipe_bytearray(input_data)

        if completed.returncode == 0:
            return True, ""
        output = completed.stderr or completed.stdout or b""
        return False, output.decode(errors="replace").strip()

    def _apply_info(self, crash: CrashReport, info: str) -> None:
        """Enrich a crash report with metadata from coredumpctl info."""
        values: dict[str, str] = {}
        for line in info.splitlines():
            match = re.match(r"^\s*([A-Za-z][A-Za-z ]*?):\s*(.*)$", line)
            if match:
                values[match.group(1).strip()] = match.group(2).strip()

        command_line = values.get("Command Line")
        if command_line:
            try:
                crash.cmdline = shlex.split(command_line)
            except ValueError:
                crash.cmdline = command_line.split()

        executable = values.get("Executable")
        if executable:
            crash.executable = Path(executable).name
            crash.executable_path = Path(executable)

        cgroup = values.get("Control Group")
        if cgroup:
            crash.cgroup = cgroup

        unit = values.get("Unit")
        if unit:
            crash.systemd_unit = unit

        boot_id = values.get("Boot ID")
        if boot_id:
            crash.boot_id = boot_id

        machine_id = values.get("Machine ID")
        if machine_id:
            crash.machine_id = machine_id

    def _parse_info_stack(self, info: str) -> list[StackFrame]:
        """Parse the stack trace embedded in coredumpctl info's message."""
        frames: list[StackFrame] = []
        for line in info.splitlines():
            match = re.match(
                r"^\s*#(\d+)\s+(0x[0-9a-fA-F]+)\s+(.*?)\s*$", line
            )
            if not match:
                continue

            frame_number = int(match.group(1))
            address = int(match.group(2), 16)
            body = match.group(3).strip()

            function = "??"
            module = "??"
            offset = 0

            functions_match = re.match(r"^(?P<func>.*?)\s*\((?P<mod>[^)]*)\)\s*$", body)
            if functions_match:
                func = functions_match.group("func").strip()
                if func and func not in ("n/a", "??"):
                    function = func
                module_info = functions_match.group("mod").strip()
                module_match = re.match(
                    r"^(?P<module>.+?)\s*\+\s*0x(?P<offset>[0-9a-fA-F]+)$",
                    module_info,
                )
                if module_match:
                    module_path = module_match.group("module").strip()
                    module = Path(module_path).name
                    offset = int(module_match.group("offset"), 16)
                elif module_info:
                    module = Path(module_info).name
            elif body and body not in ("n/a", "??"):
                function = body

            frames.append(
                StackFrame(
                    frame_number=frame_number,
                    address=address,
                    function=function,
                    module=module,
                    offset=offset,
                )
            )

        return frames

    async def _extract_core(self, pid: int) -> Path | None:
        """Extract a decompressed core file to a temporary path."""
        fd, name = tempfile.mkstemp(prefix="crash-report-tui-", suffix=".core")
        os.close(fd)
        path = Path(name)

        result = await self._run(
            [
                self.coredumpctl_path,
                "dump",
                str(pid),
                f"--output={path}",
            ],
            timeout=120,
        )

        valid = (
            result is not None
            and result.returncode == 0
            and path.exists()
            and path.stat().st_size > 0
        )
        if not valid:
            path.unlink(missing_ok=True)
            return None
        return path

    async def _get_stack_eu_stack(
        self, core_path: Path, exe_path: Path | None
    ) -> list[StackFrame]:
        """Get stack trace using eu-stack."""
        cmd = ["eu-stack", f"--core={core_path}", "-m"]
        if exe_path is not None and exe_path.exists():
            cmd.extend(["-e", str(exe_path)])

        result = await self._run(cmd, timeout=30)
        if result is None or not result.stdout.strip():
            return []
        return self._parse_eu_stack_output(result.stdout)

    def _parse_eu_stack_output(self, output: str) -> list[StackFrame]:
        """Parse eu-stack output into StackFrames.

        Handles both the modern (`#0  0xADDR func - module`) and legacy
        (`0xADDR func+0xOFFSET (/path/to/module)`) formats.
        """
        frames: list[StackFrame] = []
        for index, raw_line in enumerate(output.strip().splitlines()):
            line = raw_line.strip()
            if not line or line.startswith(("PID ", "TID ")):
                continue

            frame_number: int | None = None
            address = 0
            function = "??"
            module = "??"
            offset = 0

            modern = re.match(
                r"^#(\d+)\s+(0x[0-9a-fA-F]+)\s*(.*?)\s+-\s+(\S+)\s*$", line
            )
            if modern:
                frame_number = int(modern.group(1))
                address = int(modern.group(2), 16)
                function = modern.group(3).strip() or "??"
                module = Path(modern.group(4)).name
            else:
                modern_no_module = re.match(
                    r"^#(\d+)\s+(0x[0-9a-fA-F]+)\s+(.+?)\s*$", line
                )
                if modern_no_module:
                    frame_number = int(modern_no_module.group(1))
                    address = int(modern_no_module.group(2), 16)
                    function = modern_no_module.group(3).strip() or "??"
                else:
                    legacy = re.match(
                        r"^(0x[0-9a-fA-F]+)\s+([^\s+]+)(?:\+0x([0-9a-fA-F]+))?"
                        r"\s*(?:\(([^)]+)\))?",
                        line,
                    )
                    if not legacy:
                        continue
                    address = int(legacy.group(1), 16)
                    function = legacy.group(2)
                    offset = int(legacy.group(3), 16) if legacy.group(3) else 0
                    module_path = legacy.group(4)
                    module = (
                        Path(module_path).name if module_path else "??"
                    )
                    frame_number = index

            if function in ("n/a", ""):
                function = "??"

            frames.append(
                StackFrame(
                    frame_number=frame_number,
                    address=address,
                    function=function,
                    module=module,
                    offset=offset,
                )
            )

        return frames

    async def _get_gdb_details(
        self, core_path: Path, exe_path: Path | None
    ) -> tuple[list[StackFrame], RegisterState | None, list[MemoryMapEntry]]:
        """Run gdb once to get a backtrace, registers and memory maps."""
        if not self._has_gdb:
            return [], None, []

        cmd = [
            "gdb",
            "-batch",
            "-nx",
            "-ex",
            "set pagination off",
            "-ex",
            "set debuginfod enabled off",
            "-ex",
            "set confirm off",
            "-ex",
            "bt",
            "-ex",
            f"echo {_INFO_REGISTERS_MARKER}\\n",
            "-ex",
            "info registers",
            "-ex",
            f"echo {_INFO_MAPS_MARKER}\\n",
            "-ex",
            "info proc mappings",
        ]
        if exe_path is not None and exe_path.exists():
            cmd.extend([str(exe_path), str(core_path)])
        else:
            cmd.extend(["-c", str(core_path)])

        result = await self._run(cmd, timeout=60)
        if result is None or not result.stdout:
            return [], None, []

        output = result.stdout
        if _INFO_REGISTERS_MARKER in output:
            bt_text, rest = output.split(_INFO_REGISTERS_MARKER, 1)
        else:
            bt_text, rest = output, ""

        if _INFO_MAPS_MARKER in rest:
            registers_text, maps_text = rest.split(_INFO_MAPS_MARKER, 1)
        else:
            registers_text, maps_text = rest, ""

        frames = self._parse_gdb_bt_output(bt_text)
        registers = self._parse_gdb_registers(registers_text)
        maps = self._parse_gdb_memory_maps(maps_text)
        return frames, registers, maps

    def _parse_gdb_bt_output(self, output: str) -> list[StackFrame]:
        """Parse gdb 'bt' output into StackFrames."""
        frames: list[StackFrame] = []
        seen: set[int] = set()
        pattern = re.compile(
            r"^#(\d+)\s+(0x[0-9a-fA-F]+)\s+in\s+(\S+)"
            r"(?:\s*\([^)]*\))?(?:\s+from\s+(\S+))?"
            r"(?:\s+at\s+(.+?):(\d+))?\s*$"
        )

        for line in output.strip().split("\n"):
            match = pattern.match(line.strip())
            if not match:
                continue

            frame_num, addr_str, func, module, src_file, src_line = match.groups()
            frame_number = int(frame_num)
            if frame_number in seen:
                continue
            seen.add(frame_number)

            frames.append(
                StackFrame(
                    frame_number=frame_number,
                    address=int(addr_str, 16),
                    function=func if func != "??" else "??",
                    module=Path(module).name if module else "??",
                    offset=0,
                    source_file=src_file,
                    source_line=int(src_line) if src_line else None,
                )
            )

        return frames

    def _parse_gdb_registers(self, output: str) -> RegisterState | None:
        """Parse gdb 'info registers' output."""
        registers: dict[str, int] = {}
        pattern = re.compile(r"^([a-z][a-z0-9_]*)\s+(0x[0-9a-fA-F]+)")

        for line in output.strip().splitlines():
            match = pattern.match(line.strip())
            if not match:
                continue
            registers[match.group(1)] = int(match.group(2), 16)

        if not registers:
            return None
        return RegisterState(registers=registers)

    def _parse_registers(self, output: str) -> RegisterState:
        """Parse register output in the `RAX: 0x...` format."""
        registers = {}
        pattern = re.compile(r"^([A-Z]+):\s+(0x[0-9a-fA-F]+)", re.MULTILINE)

        for match in pattern.finditer(output):
            registers[match.group(1).lower()] = int(match.group(2), 16)

        return RegisterState(registers=registers)

    def _parse_gdb_memory_maps(self, output: str) -> list[MemoryMapEntry]:
        """Parse gdb 'info proc mappings' output."""
        maps: list[MemoryMapEntry] = []
        pattern = re.compile(
            r"^\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)"
            r"\s+(0x[0-9a-fA-F]+)\s*(.*)$"
        )

        for line in output.strip().splitlines():
            match = pattern.match(line)
            if not match:
                continue

            start_str, end_str, _size_str, offset_str, pathname = match.groups()
            maps.append(
                MemoryMapEntry(
                    start=int(start_str, 16),
                    end=int(end_str, 16),
                    permissions="????",
                    offset=int(offset_str, 16),
                    device="",
                    inode=0,
                    pathname=pathname.strip() or "[anonymous]",
                )
            )

        return maps

    def _parse_memory_maps(self, output: str) -> list[MemoryMapEntry]:
        """Parse /proc-style memory map output."""
        maps = []
        pattern = re.compile(
            r"^([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([rwxps-]+)\s+"
            r"([0-9a-fA-F]+)\s+([0-9a-fA-F:]+)\s+(\d+)\s+(.*)$"
        )

        for line in output.strip().split("\n"):
            match = pattern.match(line.strip())
            if not match:
                continue

            start_str, end_str, perms, offset_str, device, inode_str, pathname = (
                match.groups()
            )
            maps.append(
                MemoryMapEntry(
                    start=int(start_str, 16),
                    end=int(end_str, 16),
                    permissions=perms,
                    offset=int(offset_str, 16),
                    device=device,
                    inode=int(inode_str),
                    pathname=pathname.strip() or "[anonymous]",
                )
            )

        return maps


async def parse_crash_report(
    pid: int, coredumpctl_path: str = "coredumpctl"
) -> CrashReport | None:
    """Convenience function to parse a single crash by PID."""
    parser = Parser(coredumpctl_path)
    crashes = await parser.list_crashes()
    for crash in crashes:
        if crash.pid == pid:
            return await parser.load_crash_details(crash)
    return None

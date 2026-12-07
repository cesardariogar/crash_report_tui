"""Crash detail screen for viewing crash information."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Container, Horizontal, VerticalScroll
from textual.screen import Screen
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Label,
    Static,
    TabbedContent,
    TabPane,
)

from crash_report_tui.models import CrashReport
from crash_report_tui.utils import format_size, format_timestamp


class CrashDetailScreen(Screen):
    """Screen showing detailed crash information."""

    BINDINGS = [
        ("escape", "back", "Back"),
        ("q", "app.quit", "Quit"),
        ("c", "copy_stack", "Copy Stack"),
    ]

    def __init__(self, crash: CrashReport) -> None:
        super().__init__()
        self.crash = crash
        self._loading = False

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Container(id="detail_container"):
            yield Horizontal(
                Label(
                    f"Crash Details: {self.crash.display_name}", classes="title"
                ),
                Label(f"[{self.crash.signal.name}]", classes="signal-badge"),
                id="detail_header",
            )
            with TabbedContent(
                "Overview",
                "Stack Trace",
                "Registers",
                "Memory Maps",
                "Raw Data",
                id="detail_tabs",
            ):
                yield TabPane("Overview", self._compose_overview(), id="tab_overview")
                yield TabPane(
                    "Stack Trace", self._compose_stack_trace(), id="tab_stack"
                )
                yield TabPane(
                    "Registers", self._compose_registers(), id="tab_registers"
                )
                yield TabPane(
                    "Memory Maps", self._compose_memory_maps(), id="tab_maps"
                )
                yield TabPane("Raw Data", self._compose_raw(), id="tab_raw")
        yield Footer()

    def _compose_overview(self) -> Container:
        """Compose overview tab."""
        crash = self.crash
        info_lines = [
            ("PID", str(crash.pid)),
            ("TID", str(crash.tid)),
            ("UID/GID", f"{crash.uid}/{crash.gid}"),
            ("Executable", crash.executable),
            ("Path", str(crash.executable_path) if crash.executable_path else "N/A"),
            ("Signal", f"{crash.signal.name} ({crash.signal.description})"),
            ("Time", format_timestamp(crash.timestamp, relative=False)),
            ("Time Ago", format_timestamp(crash.timestamp, relative=True)),
            ("Boot ID", crash.boot_id[:16] + "..." if crash.boot_id else "N/A"),
            ("Machine ID", crash.machine_id[:16] + "..." if crash.machine_id else "N/A"),
            ("Core Path", str(crash.core_path) if crash.core_path else "N/A"),
            ("Cmdline", " ".join(crash.cmdline) if crash.cmdline else "N/A"),
            ("Systemd Unit", crash.systemd_unit or "N/A"),
            ("CGroup", crash.cgroup or "N/A"),
            ("Stack Frames", str(len(crash.stack_frames))),
            ("Has Symbols", "Yes" if crash.has_symbols() else "No"),
        ]

        content = "\n".join(
            f"[bold]{label}:[/bold] {value}" for label, value in info_lines
        )
        return Container(
            Static(content, classes="overview-content", markup=True),
            classes="tab-content",
        )

    def _compose_stack_trace(self) -> Container:
        """Compose stack trace tab."""
        table: DataTable = DataTable(id="stack_table", show_header=True, cursor_type="row")
        table.add_columns("#", "Address", "Function", "Module", "Offset", "Source")
        return Container(VerticalScroll(table, id="stack_scroll"), classes="tab-content")

    def _compose_registers(self) -> Container:
        """Compose registers tab."""
        if self.crash.registers and self.crash.registers.registers:
            reg_lines = []
            # Group registers
            groups = {
                "General": ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip"],
                "Extended": ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"],
                "Segment": ["cs", "ds", "es", "fs", "gs", "ss"],
                "Flags": ["rflags", "eflags"],
            }

            for group_name, regs in groups.items():
                group_lines = [f"[bold]{group_name}:[/bold]"]
                for reg in regs:
                    if reg in self.crash.registers.registers:
                        val = self.crash.registers.registers[reg]
                        group_lines.append(f"  {reg.upper()} = {val:#018x}")
                if len(group_lines) > 1:
                    reg_lines.extend(group_lines)
                    reg_lines.append("")

            # Any remaining
            shown = set()
            for group_regs in groups.values():
                shown.update(group_regs)
            for reg, val in sorted(self.crash.registers.registers.items()):
                if reg not in shown:
                    reg_lines.append(f"  {reg.upper()} = {val:#018x}")

            content = "\n".join(reg_lines)
        else:
            content = "[dim]No register data available[/dim]"

        return Container(
            Static(content, classes="registers-content", markup=True),
            classes="tab-content",
        )

    def _compose_memory_maps(self) -> Container:
        """Compose memory maps tab."""
        table: DataTable = DataTable(id="maps_table", show_header=True, cursor_type="row")
        table.add_columns("Start", "End", "Size", "Perms", "Offset", "Path")
        return Container(VerticalScroll(table, id="maps_scroll"), classes="tab-content")

    def _compose_raw(self) -> Container:
        """Compose raw data tab."""
        import json

        raw = self.crash.raw_coredumpctl_json or {}
        content = json.dumps(raw, indent=2, default=str)
        return Container(
            VerticalScroll(Static(content, classes="raw-content", markup=False), id="raw_scroll"),
            classes="tab-content",
        )

    async def on_mount(self) -> None:
        """Initialize detail view."""
        pass

    async def update_crash(self, crash: CrashReport) -> None:
        """Update with detailed crash data."""
        self.crash = crash
        await self._populate_stack_trace()
        await self._populate_memory_maps()
        # Refresh overview
        overview = self.query_one("#tab_overview .overview-content", Static)
        if overview:
            info_lines = [
                ("PID", str(crash.pid)),
                ("TID", str(crash.tid)),
                ("UID/GID", f"{crash.uid}/{crash.gid}"),
                ("Executable", crash.executable),
                ("Path", str(crash.executable_path) if crash.executable_path else "N/A"),
                ("Signal", f"{crash.signal.name} ({crash.signal.description})"),
                ("Time", format_timestamp(crash.timestamp, relative=False)),
                ("Time Ago", format_timestamp(crash.timestamp, relative=True)),
                ("Boot ID", crash.boot_id[:16] + "..." if crash.boot_id else "N/A"),
                ("Machine ID", crash.machine_id[:16] + "..." if crash.machine_id else "N/A"),
                ("Core Path", str(crash.core_path) if crash.core_path else "N/A"),
                ("Cmdline", " ".join(crash.cmdline) if crash.cmdline else "N/A"),
                ("Systemd Unit", crash.systemd_unit or "N/A"),
                ("CGroup", crash.cgroup or "N/A"),
                ("Stack Frames", str(len(crash.stack_frames))),
                ("Has Symbols", "Yes" if crash.has_symbols() else "No"),
            ]
            content = "\n".join(f"[bold]{label}:[/bold] {value}" for label, value in info_lines)
            overview.update(content)

    async def _populate_stack_trace(self) -> None:
        """Populate stack trace table."""
        table = self.query_one("#stack_table", DataTable)
        table.clear()
        for frame in self.crash.stack_frames:
            source = ""
            if frame.source_file:
                source = (
                    f"{frame.source_file}:{frame.source_line}"
                    if frame.source_line
                    else frame.source_file
                )
            table.add_row(
                str(frame.frame_number),
                frame.address_hex,
                frame.function,
                frame.module,
                frame.offset_hex,
                source,
            )

    async def _populate_memory_maps(self) -> None:
        """Populate memory maps table."""
        table = self.query_one("#maps_table", DataTable)
        table.clear()
        for entry in self.crash.memory_maps:
            table.add_row(
                entry.start_hex,
                entry.end_hex,
                format_size(entry.size),
                entry.permissions,
                f"0x{entry.offset:x}",
                entry.pathname,
            )

    def action_back(self) -> None:
        """Go back to crash list."""
        self.app.pop_screen()

    def action_copy_stack(self) -> None:
        """Copy stack trace to clipboard."""
        lines = [f"Crash: {self.crash.display_name} ({self.crash.signal.name})"]
        lines.append("=" * 60)
        for frame in self.crash.stack_frames:
            line = f"#{frame.frame_number:2d}  {frame.address_hex}  {frame.function}"
            if frame.module != "??":
                line += f"  ({frame.module}{frame.offset_hex})"
            if frame.source_file:
                line += f"  at {frame.source_file}"
                if frame.source_line:
                    line += f":{frame.source_line}"
            lines.append(line)

        text = "\n".join(lines)
        self.app.copy_to_clipboard(text)
        self.notify("Stack trace copied to clipboard", title="Copied")
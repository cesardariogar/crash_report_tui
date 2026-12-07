# Crash Report TUI

A Terminal User Interface (TUI) for browsing and analyzing Linux crash reports from systemd-coredump.

<img width="1355" height="745" alt="image" src="https://github.com/user-attachments/assets/4c253f49-50c6-4236-9fc7-969cf8b27f57" />

<img width="1355" height="745" alt="image" src="https://github.com/user-attachments/assets/f5a909a7-f254-4b0c-a53b-1105c89a0485" />

## Features

- **Crash List**: Browse all crashes with filtering and search
- **Detailed View**: Stack traces, registers, memory maps, and metadata
- **Signal Analysis**: Human-readable signal descriptions
- **Keyboard-driven**: Arrow-key navigation, Enter, Escape, / for search
- **Real-time**: Refresh to pick up new crashes

## Screenshots

*(TBD)*

## Installation

### Requirements

- Python 3.11+
- `systemd-coredump` (for `coredumpctl` command)
- `gdb` — used for stack traces, registers and memory maps
- Optional: `elfutils` (provides `eu-stack`) — improves stack traces when available

On Fedora/RHEL:
```bash
sudo dnf install systemd-coredump elfutils gdb
```

On Arch:
```bash
sudo pacman -S systemd elfutils gdb
```

On Debian/Ubuntu:
```bash
sudo apt install systemd-coredump elfutils gdb
```

### Install from source

```bash
git clone https://github.com/revenant/crash-report-tui
cd crash-report-tui
pip install -e ".[dev]"
```

## Usage

```bash
# Run the TUI
crash-report-tui

# Or run directly
python -m crash_report_tui
```

### Key Bindings

| Key | Action |
|-----|--------|
| `↑` / `↓` | Navigate crash list |
| `Enter` | View crash details |
| `/` | Search/filter crashes |
| `Escape` | Clear search / Go back |
| `r` | Refresh crash list |
| `q` | Quit |
| `d` | Toggle dark mode |

In detail view:
| Key | Action |
|-----|--------|
| `←` / `→` | Switch tabs |
| `c` | Copy stack trace to clipboard |
| `Escape` | Back to crash list |

## Architecture

```
crash_report_tui/
├── src/crash_report_tui/
│   ├── app.py           # Main Textual App
│   ├── models.py        # Data models (CrashReport, StackFrame, etc.)
│   ├── parser.py        # coredumpctl parsing logic
│   ├── utils.py         # Helper functions
│   ├── screens/
│   │   ├── crash_list.py    # Crash list screen
│   │   └── crash_detail.py  # Detail view screen
│   └── widgets/
│       └── crash_table.py   # Custom DataTable widget
└── tests/
```

### Data Flow

1. `Parser.list_crashes()` → `coredumpctl list --json=short` → `CrashReport` objects
2. User selects crash → `Parser.load_crash_details()` → `coredumpctl info` metadata/stack trace, then `coredumpctl dump` to a temporary core analysed with `eu-stack`/`gdb` for frames, registers and memory maps
3. Details displayed in tabbed detail view

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Run with coverage
pytest --cov=crash_report_tui

# Lint
ruff check .
ruff format .

# Type check
mypy src/
```

## Configuration

No configuration is required. The following future options are planned but not yet implemented:

- Custom `coredumpctl` path (currently configurable only via `Parser(...)`)
- Default filters
- Theme selection
- Symbol resolver paths

## License

MIT License — see LICENSE file for details.

# Crash Report TUI

A Terminal User Interface (TUI) for browsing and analyzing Linux crash reports from systemd-coredump.

<img width="1359" height="722" alt="image" src="https://github.com/user-attachments/assets/f77f821b-85c9-4064-b098-996183fd17b8" />

<img width="1359" height="722" alt="image" src="https://github.com/user-attachments/assets/e519cb09-81f8-4c72-9d62-613077d20480" />


## Features

- **Crash List**: Browse all crashes with filtering and search
- **Detailed View**: Stack traces, registers, memory maps, and metadata
- **Signal Analysis**: Human-readable signal descriptions
- **Cleanup**: Mark and delete individual core dumps, or delete them all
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
| `Space` | Mark/unmark the selected crash |
| `x` | Delete marked crashes |
| `X` | Delete all crashes |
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

### Deleting crash dumps

Core files are owned by root on most systems. Deleting them therefore requires
either passwordless `sudo` or entering your sudo password in the confirmation
dialog. Deletion cannot be undone.

Only regular files with a `core.` prefix directly inside
`/var/lib/systemd/coredump` are eligible for deletion; symlinks and paths outside
that directory are rejected. `sudo` and `rm` are invoked from fixed trusted
paths with a minimal environment. The password is sent on stdin, held in a
mutable buffer, and wiped on a best-effort basis after use. The app also disables
its own core dumps before accepting a password. These measures reduce exposure
but cannot guarantee that copies never remain in memory owned by Python, Textual,
`sudo`, or the kernel.

`coredumpctl` reads crash metadata from the systemd journal, and the journal
does not support removing individual entries. Deleting through this app removes
the core dump file and hides the entry, because `coredumpctl` then reports the
core as missing. The journal message itself may remain until journal rotation.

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
│   │   ├── crash_detail.py  # Detail view screen
│   │   └── dialogs.py       # Delete and sudo password dialogs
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

"""Entry point for crash-report-tui."""

from crash_report_tui.app import CrashReportApp


def main() -> None:
    """Run the crash report TUI application."""
    app = CrashReportApp()
    app.run()


if __name__ == "__main__":
    main()
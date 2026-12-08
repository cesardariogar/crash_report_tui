"""Modal dialogs used by the crash list screen."""

from __future__ import annotations

from textual import on
from textual.app import ComposeResult
from textual.containers import Container, Horizontal
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label


class DeleteConfirmScreen(ModalScreen[bool]):
    """Ask for confirmation before deleting crash dumps."""

    BINDINGS = [
        ("escape", "cancel", "Cancel"),
        ("n", "cancel", "Cancel"),
        ("y", "confirm", "Delete"),
    ]

    def __init__(self, count: int, *, delete_all: bool = False) -> None:
        super().__init__()
        self.count = count
        self.delete_all = delete_all

    def compose(self) -> ComposeResult:
        noun = "crash" if self.count == 1 else "crashes"
        target = f"all {self.count} {noun}" if self.delete_all else f"{self.count} marked {noun}"
        with Container(id="delete_dialog"):
            yield Label("Delete crash dumps?", classes="dialog-title")
            yield Label(
                f"Delete {target}? This removes the core dump files from disk "
                "and cannot be undone. Journal metadata may remain until rotation.",
                classes="dialog-message",
            )
            with Horizontal(classes="dialog-buttons"):
                yield Button("Delete", id="confirm_delete", variant="error")
                yield Button("Cancel", id="cancel_delete")

    def action_confirm(self) -> None:
        self.dismiss(True)

    def action_cancel(self) -> None:
        self.dismiss(False)

    @on(Button.Pressed)
    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm_delete")


class SudoPasswordScreen(ModalScreen[bytearray | None]):
    """Ask for a sudo password when the core files are owned by root."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def compose(self) -> ComposeResult:
        with Container(id="sudo_dialog"):
            yield Label("Administrator password required", classes="dialog-title")
            yield Label(
                "Core dump files are owned by root. Enter your sudo password to delete them.",
                classes="dialog-message",
            )
            yield Input(
                password=True,
                placeholder="sudo password",
                id="sudo_password",
            )
            with Horizontal(classes="dialog-buttons"):
                yield Button("Delete", id="confirm_sudo", variant="error")
                yield Button("Cancel", id="cancel_sudo")

    def on_mount(self) -> None:
        self.call_after_refresh(self._focus_password)

    def _focus_password(self) -> None:
        self.query_one("#sudo_password", Input).focus()

    def _clear_input(self) -> None:
        self.query_one("#sudo_password", Input).value = ""

    def action_cancel(self) -> None:
        self._clear_input()
        self.dismiss(None)

    def _submit(self) -> None:
        input_widget = self.query_one("#sudo_password", Input)
        password = input_widget.value
        self._clear_input()
        if "\n" in password or "\x00" in password:
            self.notify(
                "Password must not contain control characters",
                severity="error",
            )
            self.call_after_refresh(self._focus_password)
            return
        data = bytearray(password.encode("utf-8")) if password else None
        del password
        self.dismiss(data)

    @on(Input.Submitted, "#sudo_password")
    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    @on(Button.Pressed)
    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "confirm_sudo":
            self._submit()
        else:
            self.action_cancel()

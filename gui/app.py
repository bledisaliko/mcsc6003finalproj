"""FileSecure main window: screen switching, sessions and error display.

``FileSecureGUI`` owns the session token returned by ``AuthService.login`` and
passes it with every backend call. It also:

- runs slow work (Argon2 key derivation, encryption) on a worker thread and
  applies results on the Tk thread (Tk widgets are not thread-safe);
- returns to the login screen when the backend reports an expired or invalid
  session, using a watchdog that never extends the session by itself;
- turns exceptions into safe messages (no internal details are displayed).
"""

from __future__ import annotations

import logging
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Callable

import customtkinter as ctk

from auth import SESSION_IDLE_TIMEOUT
from config import APP_NAME, resource_path
from file_service import AuthError, IntegrityFailure, PermissionDenied, ValidationError
from gui.auth_screens import LoginScreen, SetupScreen
from gui.components import Banner
from gui.shell import MainShell
from gui.theme import BG, CARD, CARD_ALT, FONT_FAMILY, MUTED, PANEL, PRIMARY, TEXT

# How often the idle-session watchdog runs (milliseconds).
WATCHDOG_MS = 15_000
_log = logging.getLogger(__name__)


class FileSecureGUI(ctk.CTk):
    """Main window. Holds the session token and switches between screens.

    Security decisions are never made here: the token is passed to
    ``FileSecureApp`` on every call and the backend checks it.
    """

    def __init__(self, app) -> None:
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        super().__init__(fg_color=BG)
        self.app = app
        self.token: str | None = None
        self.info: dict[str, Any] | None = None
        self.last_activity = time.monotonic()
        self._results: "queue.Queue[tuple[Callable, Any]]" = queue.Queue()
        self.screen: ctk.CTkFrame | None = None

        self.title(f"{APP_NAME} — Secure File Storage")
        self.geometry("1200x800")
        self.minsize(980, 660)
        self._set_icon()
        self._style_tables()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        for seq in ("<KeyPress>", "<ButtonPress>"):
            self.bind_all(seq, self._touch, add="+")
        self.after(100, self._drain_results)
        self.after(WATCHDOG_MS, self._watchdog)

        if self.app.needs_admin_bootstrap():
            self.show(SetupScreen)
        else:
            self.show(LoginScreen)

    # ----------------------------------------------------------- plumbing
    def _set_icon(self) -> None:
        ico = resource_path("assets/filesecure.ico")
        png = resource_path("assets/filesecure.png")
        try:
            if sys.platform.startswith("win") and ico.exists():
                self.iconbitmap(str(ico))
            elif png.exists():
                self._icon_img = tk.PhotoImage(file=str(png))
                self.iconphoto(True, self._icon_img)
        except tk.TclError:
            pass

    def _style_tables(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "FS.Treeview",
            background=CARD,
            fieldbackground=CARD,
            foreground=TEXT,
            rowheight=30,
            borderwidth=0,
            font=(FONT_FAMILY, 10),
        )
        style.configure(
            "FS.Treeview.Heading",
            background=PANEL,
            foreground=MUTED,
            relief="flat",
            font=(FONT_FAMILY, 10, "bold"),
            padding=(8, 6),
        )
        style.map(
            "FS.Treeview", background=[("selected", PRIMARY)], foreground=[("selected", "#FFFFFF")]
        )
        style.map("FS.Treeview.Heading", background=[("active", CARD_ALT)])
        style.layout("FS.Treeview", [("FS.Treeview.treearea", {"sticky": "nswe"})])

    def _touch(self, _event=None) -> None:
        self.last_activity = time.monotonic()

    def run_async(
        self, work: Callable[[], Any], done: Callable[[Any, BaseException | None], None]
    ) -> None:
        """Run ``work`` on a worker thread; call ``done(result, error)`` on the Tk thread."""

        def worker():
            try:
                self._results.put((done, (work(), None)))
            except BaseException as exc:  # delivered to the UI thread, never swallowed
                self._results.put((done, (None, exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _drain_results(self) -> None:
        try:
            while True:
                done, (result, error) = self._results.get_nowait()
                done(result, error)
        except queue.Empty:
            pass
        self.after(80, self._drain_results)

    def _watchdog(self) -> None:
        """Return to login once the backend idle timeout has passed with no activity.

        Only calls the backend when the GUI has been idle longer than the
        backend's idle timeout, so the check itself never extends a session.
        """
        try:
            if self.token and time.monotonic() - self.last_activity > SESSION_IDLE_TIMEOUT + 1:
                try:
                    self.app.session_info(self.token)
                except AuthError as exc:
                    self.session_lost(exc)
        finally:
            self.after(WATCHDOG_MS, self._watchdog)

    def show(self, screen_cls, **kw) -> None:
        if self.screen is not None:
            self.screen.destroy()
        self.screen = screen_cls(self, **kw)
        self.screen.pack(fill="both", expand=True)

    # ------------------------------------------------------- session flow
    def logged_in(self, token: str) -> None:
        """Store the new session token and open the main layout for the user's role."""
        self.token = token
        self.info = self.app.session_info(token)
        self._touch()
        self.show(MainShell)

    def logout(self) -> None:
        if self.token:
            try:
                self.app.logout(self.token)
            except Exception:
                _log.warning("logout call failed; local session state cleared anyway")
        self.token, self.info = None, None
        self.show(LoginScreen, message=("You have been logged out.", "success"))

    def session_lost(self, exc: BaseException) -> None:
        self.token, self.info = None, None
        msg = (
            "Your session has expired. Please log in again."
            if "expired" in str(exc)
            else "Your session is no longer valid. Please log in again."
        )
        self.show(LoginScreen, message=(msg, "warning"))

    def handle_error(self, exc: BaseException, banner: Banner | None = None) -> None:
        """Show a safe message. Session errors return to login; integrity failures alert loudly."""
        if isinstance(exc, AuthError):
            self.session_lost(exc)
            return
        text = self.app.error_message(exc)
        if isinstance(exc, IntegrityFailure):
            text = (
                "SECURITY WARNING: the file failed integrity verification (AES-GCM tag or SHA-256 "
                "mismatch). The download was blocked and no plaintext was released. The event was "
                "recorded in the audit log."
            )
            if banner:
                banner.show(text, "danger")
            messagebox.showerror("Integrity verification failed", text, parent=self)
            return
        kind = "warning" if isinstance(exc, (PermissionDenied, ValidationError)) else "danger"
        if isinstance(exc, PermissionDenied):
            text = "Access denied: " + text
        if banner:
            banner.show(text[:1].upper() + text[1:], kind)
        else:
            messagebox.showwarning(APP_NAME, text, parent=self)

    def on_close(self) -> None:
        if self.token:
            try:
                self.app.logout(self.token)
            except Exception:
                _log.warning("logout during shutdown failed")
        try:
            self.app.close()
        finally:
            self.destroy()

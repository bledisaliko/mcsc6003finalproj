"""First-run setup, login and registration screens (presentation layer).

These screens only collect credentials and display results. Password checks,
lockout, the password policy and role assignment are enforced by
``auth.AuthService``; the live password feedback shown during registration
uses the same ``validation.password_problems`` rules but is advisory only.
"""

from __future__ import annotations

import tkinter as tk
from typing import TYPE_CHECKING

import customtkinter as ctk

import validation
from config import APP_NAME, APP_VERSION
from gui.components import ShieldLogo, entry, primary_button, secondary_button
from gui.theme import (
    BG,
    BORDER,
    CARD,
    CARD_ALT,
    DANGER,
    LINK,
    MUTED,
    PRIMARY,
    PRIMARY_HOVER,
    SUCCESS,
    TEXT,
    WARNING,
    font,
)

if TYPE_CHECKING:
    from gui.app import FileSecureGUI


class AuthCard(ctk.CTkFrame):
    """Centered card used by setup, login and registration."""

    def __init__(self, gui: FileSecureGUI, title: str, subtitle: str):
        super().__init__(gui, fg_color=BG)
        self.gui = gui
        self.card = ctk.CTkFrame(
            self, fg_color=CARD, corner_radius=16, border_width=1, border_color=BORDER
        )
        self.card.place(relx=0.5, rely=0.5, anchor="center")
        inner = ctk.CTkFrame(self.card, fg_color="transparent")
        inner.pack(padx=44, pady=36)
        self.inner = inner
        ShieldLogo(inner, 64, CARD).pack(pady=(0, 10))
        ctk.CTkLabel(inner, text=APP_NAME, font=font(28, "bold"), text_color=TEXT).pack()
        ctk.CTkLabel(inner, text=title, font=font(15, "bold"), text_color=TEXT).pack(pady=(10, 0))
        ctk.CTkLabel(
            inner, text=subtitle, font=font(12), text_color=MUTED, wraplength=330, justify="center"
        ).pack(pady=(2, 18))
        self.status = ctk.CTkLabel(
            inner, text="", font=font(12), text_color=DANGER, wraplength=330, justify="left"
        )
        ctk.CTkLabel(
            self,
            text=f"v{APP_VERSION} · AES-256-GCM · Argon2id · RBAC · HMAC audit chain",
            font=font(11),
            text_color=MUTED,
        ).place(relx=0.5, rely=0.97, anchor="s")

    def field(self, label: str, placeholder: str, secret: bool = False) -> ctk.CTkEntry:
        """Add a labelled input to the card and return it."""
        ctk.CTkLabel(
            self.inner, text=label, font=font(12, "bold"), text_color=MUTED, anchor="w"
        ).pack(fill="x", pady=(6, 3))
        e = entry(self.inner, placeholder, show="•" if secret else None)
        e.pack(fill="x")
        return e

    def set_status(self, text: str, kind: str = "danger") -> None:
        color = {"danger": DANGER, "warning": WARNING, "success": SUCCESS, "info": MUTED}[kind]
        self.status.configure(text=text, text_color=color)
        if text:
            self.status.pack(fill="x", pady=(12, 0))
        else:
            self.status.pack_forget()

    def show_toggle(self, *entries: ctk.CTkEntry) -> None:
        var = tk.BooleanVar(value=False)

        def toggle():
            for e in entries:
                e.configure(show="" if var.get() else "•")

        ctk.CTkCheckBox(
            self.inner,
            text="Show password",
            variable=var,
            command=toggle,
            font=font(12),
            text_color=MUTED,
            fg_color=PRIMARY,
            hover_color=PRIMARY_HOVER,
            border_color=BORDER,
            checkbox_width=18,
            checkbox_height=18,
        ).pack(anchor="w", pady=(10, 0))


class SetupScreen(AuthCard):
    """One-time creation of the first Administrator (``AuthService.bootstrap_admin``)."""

    def __init__(self, gui: FileSecureGUI):
        super().__init__(
            gui,
            "First-run setup",
            "No administrator exists yet. Create the administrator account for this "
            "installation. This screen is only shown until an administrator exists.",
        )
        self.username = self.field("Administrator username", "e.g. sysadmin")
        self.password = self.field(
            "Password", f"At least {validation.PASSWORD_MIN_LEN} characters", True
        )
        self.confirm = self.field("Confirm password", "Repeat the password", True)
        self.show_toggle(self.password, self.confirm)
        self.btn = primary_button(self.inner, "Create administrator", self.submit)
        self.btn.pack(fill="x", pady=(18, 0))
        for e in (self.username, self.password, self.confirm):
            e.bind("<Return>", lambda _e: self.submit())
        self.username.focus_set()

    def submit(self) -> None:
        """Create the administrator on a worker thread (Argon2 hashing is slow)."""
        if self.password.get() != self.confirm.get():
            self.set_status("The passwords do not match.")
            return
        user, pw = self.username.get(), self.password.get()
        self.btn.configure(state="disabled", text="Creating…")

        def done(result, error):
            self.btn.configure(state="normal", text="Create administrator")
            if error:
                self.set_status(self.gui.app.error_message(error).capitalize() + ".")
                return
            self.gui.show(
                LoginScreen,
                message=(
                    f"Administrator '{result['username']}' created. Log in to continue.",
                    "success",
                ),
            )

        self.gui.run_async(lambda: self.gui.app.bootstrap_admin(user, pw), done)


class LoginScreen(AuthCard):
    """Username/password login with generic error and lockout messages."""

    def __init__(self, gui: FileSecureGUI, message: tuple[str, str] | None = None):
        super().__init__(gui, "Sign in", "Encrypted, integrity-verified file vault")
        self.username = self.field("Username", "Enter your username")
        self.password = self.field("Password", "Enter your password", True)
        self.show_toggle(self.password)
        self.btn = primary_button(self.inner, "Log in", self.submit)
        self.btn.pack(fill="x", pady=(18, 0))
        row = ctk.CTkFrame(self.inner, fg_color="transparent")
        row.pack(pady=(14, 0))
        ctk.CTkLabel(row, text="New here?", font=font(12), text_color=MUTED).pack(side="left")
        ctk.CTkButton(
            row,
            text="Create an account",
            command=lambda: gui.show(RegisterScreen),
            width=10,
            fg_color="transparent",
            hover_color=CARD_ALT,
            text_color=LINK,
            font=font(12, "bold"),
        ).pack(side="left", padx=4)
        self.username.bind("<Return>", lambda _e: self.password.focus_set())
        self.password.bind("<Return>", lambda _e: self.submit())
        if message:
            self.set_status(*message)
        self.username.focus_set()

    def submit(self) -> None:
        """Call ``AuthService.login`` off the UI thread; open the main window on success."""
        user, pw = self.username.get(), self.password.get()
        if not user or not pw:
            self.set_status("Enter your username and password.", "warning")
            return
        self.btn.configure(state="disabled", text="Verifying…")
        self.set_status("")

        def done(token, error):
            if not self.winfo_exists():
                return
            self.btn.configure(state="normal", text="Log in")
            self.password.delete(0, "end")
            if error:
                msg = self.gui.app.error_message(error)
                locked = "locked" in msg
                self.set_status(
                    (
                        (
                            "Account temporarily locked after repeated failed attempts. Try again later "
                            "or ask an administrator to unlock it."
                        )
                        if locked
                        else "Invalid username or password."
                    ),
                    "warning" if locked else "danger",
                )
                return
            self.gui.logged_in(token)

        self.gui.run_async(lambda: self.gui.app.login(user, pw), done)


class RegisterScreen(AuthCard):
    """Self-registration. Always creates a Standard User (no role choice exists)."""

    def __init__(self, gui: FileSecureGUI):
        super().__init__(
            gui,
            "Create an account",
            "New accounts are Standard Users. Administrator and Auditor roles can only "
            "be assigned by an administrator.",
        )
        self.username = self.field("Username", "3-32 characters, starts with a letter")
        self.password = self.field(
            "Password", f"At least {validation.PASSWORD_MIN_LEN} characters", True
        )
        self.confirm = self.field("Confirm password", "Repeat the password", True)
        self.show_toggle(self.password, self.confirm)
        self.policy = ctk.CTkLabel(
            self.inner,
            text="",
            font=font(11),
            text_color=MUTED,
            justify="left",
            anchor="w",
            wraplength=330,
        )
        self.policy.pack(fill="x", pady=(10, 0))
        self.btn = primary_button(self.inner, "Create account", self.submit)
        self.btn.pack(fill="x", pady=(14, 0))
        secondary_button(self.inner, "Back to login", lambda: gui.show(LoginScreen)).pack(
            fill="x", pady=(8, 0)
        )
        for e in (self.username, self.password, self.confirm):
            e.bind("<KeyRelease>", lambda _e: self.update_policy())
            e.bind("<Return>", lambda _e: self.submit())
        self.update_policy()
        self.username.focus_set()

    def update_policy(self) -> None:
        # Feedback only; AuthService.register enforces the same policy.
        """Show live password-policy feedback (advisory; the backend enforces it)."""
        pw = self.password.get()
        if not pw:
            self.policy.configure(
                text=f"Password: {validation.PASSWORD_MIN_LEN}+ characters, 3 of lowercase / "
                "uppercase / digits / symbols, not a common password, must not contain "
                "the username.",
                text_color=MUTED,
            )
            return
        problems = validation.password_problems(pw, self.username.get() or None)
        if self.confirm.get() and self.confirm.get() != pw:
            problems.append("passwords do not match")
        if problems:
            self.policy.configure(text="• " + "\n• ".join(problems), text_color=WARNING)
        else:
            self.policy.configure(text="✓ Password meets the policy", text_color=SUCCESS)

    def submit(self) -> None:
        """Register through ``AuthService.register`` on a worker thread."""
        if self.password.get() != self.confirm.get():
            self.set_status("The passwords do not match.")
            return
        user, pw = self.username.get(), self.password.get()
        self.btn.configure(state="disabled", text="Creating…")

        def done(result, error):
            if not self.winfo_exists():
                return
            self.btn.configure(state="normal", text="Create account")
            if error:
                self.set_status(self.gui.app.error_message(error).capitalize() + ".")
                return
            self.gui.show(
                LoginScreen,
                message=(
                    f"Account '{result['username']}' created as Standard User. "
                    "You can log in now.",
                    "success",
                ),
            )

        self.gui.run_async(lambda: self.gui.app.register(user, pw), done)

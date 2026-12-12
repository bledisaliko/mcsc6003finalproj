"""User management page (Administrator only).

Creating accounts, changing roles and unlocking accounts all go through
``AuthService`` methods that require the ``manage_users`` permission and write
audit records. Admins cannot change their own role (enforced by the backend).
"""

from __future__ import annotations

from tkinter import messagebox

import customtkinter as ctk

import validation
from gui.components import (
    Banner,
    Page,
    entry,
    fmt_ts,
    make_table,
    page_header,
    primary_button,
    secondary_button,
)
from gui.theme import BORDER, CARD, MUTED, NEUTRAL_BTN, NEUTRAL_HOVER, ROLE_LABELS, TEXT, font

ROLE_CHOICES = ["user", "auditor", "admin"]


class UsersPage(Page):
    """List accounts; change roles, unlock and create accounts (backend-authorized)."""

    def __init__(self, master, gui, shell):
        super().__init__(master, gui, shell)
        page_header(
            self,
            "User Management",
            "Administrator only · every change is authorized by the backend and audited",
        )
        self.banner = Banner(self)
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)
        self._build_user_table(body)
        side = ctk.CTkFrame(
            body, fg_color=CARD, corner_radius=12, border_width=1, border_color=BORDER
        )
        side.grid(row=0, column=1, sticky="nsew", padx=(9, 0))
        self._build_selected_user_controls(side)
        ctk.CTkFrame(side, height=1, fg_color=BORDER).pack(fill="x", padx=16, pady=16)
        self._build_create_account_form(side)
        self.refresh()

    def _build_user_table(self, parent) -> None:
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid(row=0, column=0, sticky="nsew", padx=(0, 9))
        self.tree = make_table(
            frame,
            [
                ("username", "Username", 110),
                ("role", "Role", 140),
                ("status", "Status", 70),
                ("failed", "Failed", 60),
                ("created", "Created", 130),
            ],
        )

    def _role_menu(self, parent) -> ctk.CTkOptionMenu:
        return ctk.CTkOptionMenu(
            parent,
            values=ROLE_CHOICES,
            width=200,
            fg_color=NEUTRAL_BTN,
            button_color=NEUTRAL_HOVER,
            font=font(12),
        )

    def _build_selected_user_controls(self, parent) -> None:
        ctk.CTkLabel(
            parent, text="Selected user", font=font(15, "bold"), text_color=TEXT, anchor="w"
        ).pack(fill="x", padx=16, pady=(14, 6))
        self.role_menu = self._role_menu(parent)
        self.role_menu.pack(anchor="w", padx=16)
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=(8, 0))
        primary_button(row, "Change role", self.change_role, width=130).pack(side="left")
        secondary_button(row, "Unlock", self.unlock, width=90).pack(side="left", padx=8)

    def _build_create_account_form(self, parent) -> None:
        ctk.CTkLabel(
            parent, text="Create account", font=font(15, "bold"), text_color=TEXT, anchor="w"
        ).pack(fill="x", padx=16)
        self.new_user = entry(parent, "Username", width=260)
        self.new_user.pack(anchor="w", padx=16, pady=(8, 0))
        self.new_pw = entry(
            parent,
            f"Temporary password ({validation.PASSWORD_MIN_LEN}+ chars)",
            show="•",
            width=260,
        )
        self.new_pw.pack(anchor="w", padx=16, pady=(8, 0))
        self.new_role = self._role_menu(parent)
        self.new_role.pack(anchor="w", padx=16, pady=(8, 0))
        primary_button(parent, "Create account", self.create, width=160).pack(
            anchor="w", padx=16, pady=(10, 0)
        )
        ctk.CTkLabel(
            parent,
            text="Note: a user's files are encrypted under a key derived from "
            "their own password, so administrators cannot decrypt other "
            "users' files.",
            font=font(11),
            text_color=MUTED,
            wraplength=250,
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=16, pady=(14, 14))

    def refresh(self) -> None:
        """Reload the account list (requires ``manage_users``)."""
        users = self.call(lambda: self.gui.app.list_users(self.token), self.banner)
        if users is None:
            return
        self.tree.delete(*self.tree.get_children())
        for u in users:
            tag = "warning" if u["status"] == "Locked" else ""
            self.tree.insert(
                "",
                "end",
                iid=u["username"],
                tags=(tag,),
                values=(
                    u["username"],
                    ROLE_LABELS.get(u["role"], u["role"]),
                    u["status"],
                    u["failed_attempts"],
                    fmt_ts(u["created_at"]),
                ),
            )

    def _selected(self) -> str | None:
        sel = self.tree.selection()
        if not sel:
            self.banner.show("Select a user in the table first.", "info")
            return None
        return sel[0]

    def change_role(self) -> None:
        """Change the selected user's role after confirmation."""
        name = self._selected()
        if not name:
            return
        role = self.role_menu.get()
        if not messagebox.askyesno(
            "Change role", f"Change {name}'s role to {ROLE_LABELS[role]}?", parent=self.gui
        ):
            return
        if self.call(lambda: self.gui.app.set_role(self.token, name, role) or True, self.banner):
            self.banner.show(f"{name} is now {ROLE_LABELS[role]}.", "success")
            self.refresh()

    def unlock(self) -> None:
        name = self._selected()
        if name and self.call(
            lambda: self.gui.app.unlock_user(self.token, name) or True, self.banner
        ):
            self.banner.show(f"{name} has been unlocked.", "success")
            self.refresh()

    def create(self) -> None:
        user, pw, role = self.new_user.get(), self.new_pw.get(), self.new_role.get()

        def done(result, error):
            if not self.winfo_exists():
                return
            if error:
                self.gui.handle_error(error, self.banner)
                return
            for e in (self.new_user, self.new_pw):
                e.delete(0, "end")
                if hasattr(e, "_activate_placeholder"):
                    e._activate_placeholder()  # CTkEntry does not restore it after delete()
            self.banner.show(
                f"Created '{result['username']}' as {ROLE_LABELS[result['role']]}.", "success"
            )
            self.refresh()

        self.gui.run_async(lambda: self.gui.app.create_user(self.token, user, pw, role), done)

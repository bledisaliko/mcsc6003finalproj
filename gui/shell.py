"""Main application layout after login: sidebar navigation and page area.

The navigation shows only the pages the signed-in role can use (from
``FileSecureApp.session_info``). This is a usability feature, not access
control: every page still calls the backend, which re-checks the session and
the role on each request.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import customtkinter as ctk

from auth import SESSION_IDLE_TIMEOUT
from config import APP_NAME
from gui.audit_viewer import AuditPage
from gui.components import ShieldLogo, danger_button
from gui.dashboard import DashboardPage
from gui.files import FilesPage, UploadPage
from gui.theme import (
    BG,
    BORDER,
    CARD,
    CARD_ALT,
    MUTED,
    PANEL,
    PRIMARY,
    ROLE_COLORS,
    ROLE_LABELS,
    SUCCESS,
    TEXT,
    font,
)
from gui.user_management import UsersPage

if TYPE_CHECKING:
    from gui.app import FileSecureGUI


class MainShell(ctk.CTkFrame):
    """Sidebar + content area shown after login.

    Only pages the role can use are listed; the backend still enforces access.
    """

    def __init__(self, gui: FileSecureGUI):
        super().__init__(gui, fg_color=BG)
        self.gui = gui
        info = gui.info or {}
        can = info.get("can", {})
        self.sidebar = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=0, width=236)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)
        self.content = ctk.CTkFrame(self, fg_color=BG)
        self.content.pack(side="left", fill="both", expand=True)

        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=18, pady=(22, 18))
        ShieldLogo(brand, 36, PANEL).pack(side="left")
        ctk.CTkLabel(brand, text=APP_NAME, font=font(19, "bold"), text_color=TEXT).pack(
            side="left", padx=10
        )

        files_label = "All Files" if info.get("list_scope") == "all" else "My Files"
        self.pages: dict[str, type] = {"Dashboard": DashboardPage, files_label: FilesPage}
        if can.get("upload"):
            self.pages["Upload File"] = UploadPage
        if can.get("view_audit"):
            self.pages["Audit Logs"] = AuditPage
        if can.get("manage_users"):
            self.pages["User Management"] = UsersPage
        self.nav: dict[str, ctk.CTkButton] = {}
        ctk.CTkLabel(
            self.sidebar, text="NAVIGATION", font=font(10, "bold"), text_color=MUTED, anchor="w"
        ).pack(fill="x", padx=22, pady=(4, 6))
        for name in self.pages:
            b = ctk.CTkButton(
                self.sidebar,
                text="   " + name,
                anchor="w",
                height=40,
                corner_radius=8,
                fg_color="transparent",
                hover_color=CARD,
                text_color=TEXT,
                font=font(13),
                command=lambda n=name: self.open(n),
            )
            b.pack(fill="x", padx=12, pady=2)
            self.nav[name] = b

        bottom = ctk.CTkFrame(
            self.sidebar, fg_color=CARD, corner_radius=10, border_width=1, border_color=BORDER
        )
        bottom.pack(side="bottom", fill="x", padx=12, pady=14)
        ctk.CTkLabel(
            bottom,
            text=info.get("username", ""),
            font=font(14, "bold"),
            text_color=TEXT,
            anchor="w",
        ).pack(fill="x", padx=12, pady=(10, 2))
        role = info.get("role", "")
        ctk.CTkLabel(
            bottom,
            text=ROLE_LABELS.get(role, role),
            font=font(11, "bold"),
            text_color="#FFFFFF",
            fg_color=ROLE_COLORS.get(role, PRIMARY),
            corner_radius=6,
            height=22,
        ).pack(anchor="w", padx=12)
        self.session_lbl = ctk.CTkLabel(
            bottom, text="● Session active", font=font(11), text_color=SUCCESS, anchor="w"
        )
        self.session_lbl.pack(fill="x", padx=12, pady=(6, 0))
        ctk.CTkLabel(
            bottom,
            text=f"Auto-logout after {SESSION_IDLE_TIMEOUT // 60} min idle",
            font=font(10),
            text_color=MUTED,
            anchor="w",
        ).pack(fill="x", padx=12)
        danger_button(bottom, "Log out", gui.logout).pack(fill="x", padx=12, pady=(10, 12))

        self.current: ctk.CTkFrame | None = None
        self.open("Dashboard")

    def open(self, name: str, **kw) -> None:
        """Replace the current page with page ``name`` and highlight its menu item."""
        if name not in self.pages:
            return
        for n, b in self.nav.items():
            b.configure(
                fg_color=CARD_ALT if n == name else "transparent",
                font=font(13, "bold") if n == name else font(13),
            )
        if self.current is not None:
            self.current.destroy()
        self.current = self.pages[name](self.content, self.gui, self, **kw)
        self.current.pack(fill="both", expand=True, padx=28, pady=24)

    def files_page_name(self) -> str:
        return next(n for n, c in self.pages.items() if c is FilesPage)

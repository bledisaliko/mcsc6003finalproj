"""Reusable widgets and helpers for the FileSecure GUI (presentation layer).

Buttons, inputs, tables, the status banner, the shield logo, value
formatting, and the ``Page`` base class used by every screen inside the main
window. ``Page.call`` is the single place where synchronous backend calls are
wrapped so errors are shown safely.
"""

from __future__ import annotations

import tkinter as tk
from datetime import datetime
from tkinter import ttk
from typing import TYPE_CHECKING, Any, Callable

import customtkinter as ctk

from gui.theme import (
    BORDER,
    CARD,
    CARD_ALT,
    DANGER,
    DANGER_HOVER,
    MUTED,
    NEUTRAL_BTN,
    NEUTRAL_HOVER,
    PRIMARY,
    PRIMARY_HOVER,
    SUCCESS,
    TEXT,
    WARNING,
    font,
)

if TYPE_CHECKING:  # imported for type hints only (avoids a circular import)
    from gui.app import FileSecureGUI
    from gui.shell import MainShell


def human_size(n: Any) -> str:
    try:
        size = float(n)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return "-"


def fmt_ts(ts: Any) -> str:
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M")
    except (TypeError, ValueError, OSError):
        return "-"


class ShieldLogo(tk.Canvas):
    """Simple vector shield + lock mark (no external image files)."""

    def __init__(self, master, size: int = 64, bg: str = CARD):
        super().__init__(master, width=size, height=size, bg=bg, highlightthickness=0)
        s = size
        pts = [
            s * 0.5,
            s * 0.06,
            s * 0.88,
            s * 0.2,
            s * 0.84,
            s * 0.58,
            s * 0.5,
            s * 0.94,
            s * 0.16,
            s * 0.58,
            s * 0.12,
            s * 0.2,
        ]
        self.create_polygon(
            pts, fill=PRIMARY, outline="#5B8DF5", width=max(1, s // 32), smooth=False
        )
        self.create_rectangle(s * 0.36, s * 0.46, s * 0.64, s * 0.7, fill=TEXT, outline="")
        self.create_arc(
            s * 0.39,
            s * 0.3,
            s * 0.61,
            s * 0.56,
            start=0,
            extent=180,
            style="arc",
            outline=TEXT,
            width=max(2, s // 18),
        )
        self.create_oval(s * 0.47, s * 0.53, s * 0.53, s * 0.59, fill=PRIMARY, outline="")


class Banner(ctk.CTkFrame):
    """Inline status message (info / success / warning / danger).

    The outer frame is packed where it is created and stays 1px tall while
    hidden, so a message always appears in the right place on the page.
    """

    COLORS = {"info": PRIMARY, "success": SUCCESS, "warning": WARNING, "danger": DANGER}

    def __init__(self, master, **kw):
        super().__init__(master, fg_color="transparent", height=1, **kw)
        self.pack(fill="x")
        self.box = ctk.CTkFrame(
            self, fg_color=CARD, corner_radius=8, border_width=1, border_color=BORDER
        )
        self.bar = ctk.CTkFrame(self.box, width=5, height=8, fg_color=PRIMARY, corner_radius=3)
        self.bar.pack(side="left", fill="y", padx=(8, 0), pady=8)
        self.label = ctk.CTkLabel(
            self.box,
            text="",
            font=font(13),
            text_color=TEXT,
            anchor="w",
            justify="left",
            wraplength=760,
        )
        self.label.pack(side="left", fill="x", expand=True, padx=12, pady=10)
        self.box.bind(
            "<Configure>", lambda e: self.label.configure(wraplength=max(200, e.width - 60))
        )
        self._visible = False

    def show(self, text: str, kind: str = "info") -> None:
        """Display ``text``; ``kind`` is info, success, warning or danger."""
        color = self.COLORS.get(kind, PRIMARY)
        self.bar.configure(fg_color=color)
        self.box.configure(border_color=color if kind in ("danger", "warning") else BORDER)
        self.label.configure(text=text)
        if not self._visible:
            self.box.pack(fill="x", pady=(0, 12))
            self._visible = True

    def hide(self) -> None:
        if self._visible:
            self.box.pack_forget()
            self._visible = False


def primary_button(master, text, command, **kw):
    return ctk.CTkButton(
        master,
        text=text,
        command=command,
        fg_color=PRIMARY,
        hover_color=PRIMARY_HOVER,
        font=font(13, "bold"),
        height=38,
        corner_radius=8,
        **kw,
    )


def secondary_button(master, text, command, **kw):
    return ctk.CTkButton(
        master,
        text=text,
        command=command,
        fg_color=NEUTRAL_BTN,
        hover_color=NEUTRAL_HOVER,
        font=font(13),
        height=36,
        corner_radius=8,
        **kw,
    )


def danger_button(master, text, command, **kw):
    return ctk.CTkButton(
        master,
        text=text,
        command=command,
        fg_color=DANGER,
        hover_color=DANGER_HOVER,
        font=font(13, "bold"),
        height=36,
        corner_radius=8,
        **kw,
    )


def entry(master, placeholder: str, show: str | None = None, width: int = 320):
    return ctk.CTkEntry(
        master,
        placeholder_text=placeholder,
        show=show or "",
        width=width,
        height=40,
        font=font(13),
        fg_color=CARD_ALT,
        border_color=BORDER,
        text_color=TEXT,
        corner_radius=8,
    )


def make_table(master, columns: list[tuple[str, str, int]], height: int = 14) -> ttk.Treeview:
    """Dark-styled ttk.Treeview with a vertical scrollbar. columns: (id, heading, width)."""
    frame = ctk.CTkFrame(
        master, fg_color=CARD, corner_radius=10, border_width=1, border_color=BORDER
    )
    frame.pack(fill="both", expand=True)
    tree = ttk.Treeview(
        frame,
        columns=[c[0] for c in columns],
        show="headings",
        style="FS.Treeview",
        height=height,
        selectmode="browse",
    )
    for cid, heading, width in columns:
        tree.heading(cid, text=heading, anchor="w")
        tree.column(cid, width=width, minwidth=60, anchor="w", stretch=True)
    sb = ctk.CTkScrollbar(frame, command=tree.yview, fg_color=CARD, button_color=BORDER)
    tree.configure(yscrollcommand=sb.set)
    tree.pack(side="left", fill="both", expand=True, padx=(8, 0), pady=8)
    sb.pack(side="right", fill="y", padx=(0, 6), pady=8)
    for tag, color in (
        ("success", SUCCESS),
        ("warning", WARNING),
        ("danger", DANGER),
        ("muted", MUTED),
    ):
        tree.tag_configure(tag, foreground=color)
    tree.frame = frame  # type: ignore[attr-defined]
    return tree


def page_header(master, title: str, subtitle: str = ""):
    """Large page title with an optional muted subtitle."""
    head = ctk.CTkFrame(master, fg_color="transparent")
    head.pack(fill="x", pady=(0, 14))
    ctk.CTkLabel(head, text=title, font=font(24, "bold"), text_color=TEXT, anchor="w").pack(
        anchor="w"
    )
    if subtitle:
        ctk.CTkLabel(head, text=subtitle, font=font(13), text_color=MUTED, anchor="w").pack(
            anchor="w", pady=(2, 0)
        )
    return head


class StatCard(ctk.CTkFrame):
    """Dashboard card showing one real value with a title and a note."""

    def __init__(self, master, title: str, value: str, note: str = "", color: str = TEXT):
        super().__init__(
            master, fg_color=CARD, corner_radius=12, border_width=1, border_color=BORDER
        )
        ctk.CTkLabel(
            self, text=title.upper(), font=font(10, "bold"), text_color=MUTED, anchor="w"
        ).pack(fill="x", padx=16, pady=(14, 0))
        ctk.CTkLabel(self, text=value, font=font(26, "bold"), text_color=color, anchor="w").pack(
            fill="x", padx=16
        )
        ctk.CTkLabel(
            self,
            text=note,
            font=font(11),
            text_color=MUTED,
            anchor="w",
            wraplength=180,
            justify="left",
        ).pack(fill="x", padx=16, pady=(0, 14))


class Page(ctk.CTkFrame):
    """Base class for pages inside the main layout.

    ``call`` wraps a synchronous backend call so any exception is shown safely
    (session errors return to login) instead of crashing the GUI.
    """

    def __init__(self, master, gui: FileSecureGUI, shell: MainShell):
        super().__init__(master, fg_color="transparent")
        self.gui, self.shell = gui, shell

    @property
    def token(self) -> str:
        return self.gui.token or ""

    def call(self, fn: Callable[[], Any], banner: Banner | None = None) -> Any:
        """Synchronous backend call with safe error handling. Returns None on error."""
        try:
            return fn()
        except Exception as exc:
            self.gui.handle_error(exc, banner)
            return None

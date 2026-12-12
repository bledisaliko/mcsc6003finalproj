"""Audit log viewer (Administrator and Auditor).

Rows and chain verification come from ``AuditLog.view_audit_log`` and
``AuditLog.verify_chain``, which require the ``view_audit`` permission. The
viewer never receives MAC values or other secret material.
"""

from __future__ import annotations

import customtkinter as ctk

from gui.components import (
    Banner,
    Page,
    fmt_ts,
    make_table,
    page_header,
    primary_button,
    secondary_button,
)
from gui.theme import AUDIT_EVENTS, AUDIT_OUTCOMES, MUTED, NEUTRAL_BTN, NEUTRAL_HOVER, font


class AuditPage(Page):
    """Filterable audit table plus one-click HMAC chain verification."""

    def __init__(self, master, gui, shell):
        super().__init__(master, gui, shell)
        page_header(
            self, "Audit Logs", "Security events, HMAC-chained so modifications can be detected"
        )
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(bar, text="Event", font=font(12), text_color=MUTED).pack(
            side="left", padx=(0, 6)
        )
        self.event = ctk.CTkOptionMenu(
            bar,
            values=AUDIT_EVENTS,
            command=lambda _v: self.refresh(),
            width=150,
            fg_color=NEUTRAL_BTN,
            button_color=NEUTRAL_HOVER,
            font=font(12),
        )
        self.event.pack(side="left")
        ctk.CTkLabel(bar, text="Outcome", font=font(12), text_color=MUTED).pack(
            side="left", padx=(14, 6)
        )
        self.outcome = ctk.CTkOptionMenu(
            bar,
            values=AUDIT_OUTCOMES,
            command=lambda _v: self.refresh(),
            width=150,
            fg_color=NEUTRAL_BTN,
            button_color=NEUTRAL_HOVER,
            font=font(12),
        )
        self.outcome.pack(side="left")
        secondary_button(bar, "Refresh", self.refresh, width=90).pack(side="left", padx=(10, 0))
        primary_button(bar, "Verify audit chain", self.verify, width=170).pack(side="right")
        self.banner = Banner(self)
        self.tree = make_table(
            self,
            [
                ("seq", "#", 50),
                ("time", "Timestamp", 150),
                ("user", "User", 100),
                ("event", "Event", 110),
                ("outcome", "Outcome", 110),
                ("file", "File / resource", 170),
                ("details", "Details", 170),
            ],
            height=16,
        )
        self.refresh()

    def refresh(self) -> None:
        """Reload rows with the selected filters (backend checks ``view_audit``)."""
        ev = self.event.get()
        oc = self.outcome.get()
        rows = self.call(
            lambda: self.gui.app.view_audit_log(
                self.token, action=None if ev == "All" else ev, outcome=None if oc == "All" else oc
            ),
            self.banner,
        )
        if rows is None:
            return
        self.tree.delete(*self.tree.get_children())
        for r in rows:
            tag = {"success": "success", "integrity_failure": "danger"}.get(r["outcome"], "warning")
            self.tree.insert(
                "",
                "end",
                tags=(tag,),
                values=(
                    r["seq"],
                    fmt_ts(r["ts"]),
                    r["user"],
                    r["action"],
                    r["outcome"],
                    r["file_id"] or "-",
                    r["details"] or "",
                ),
            )

    def verify(self) -> None:
        """Verify every record's HMAC and the chain links; show the real result."""
        status = self.call(lambda: self.gui.app.verify_audit_log(self.token), self.banner)
        if status is None:
            return
        if status.ok:
            self.banner.show(
                f"Audit chain intact: all {status.checked} records verified (HMAC-SHA256 chain and "
                "head anchor match).",
                "success",
            )
        else:
            self.banner.show(
                f"AUDIT LOG TAMPERING DETECTED: {status.reason} (first bad record: "
                f"{status.first_bad_seq}). {status.checked} records verified before the break.",
                "danger",
            )
        self.refresh()

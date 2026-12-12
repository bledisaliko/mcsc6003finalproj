"""Dashboard page: file counts, verification results, activity and protections.

All numbers come from real backend data (the authorized file list, the audit
log and a live audit-chain verification for Admin/Auditor). Nothing here is
a placeholder or simulated indicator.
"""

from __future__ import annotations

import customtkinter as ctk

from auth import SESSION_IDLE_TIMEOUT
from gui.components import Banner, Page, StatCard, fmt_ts, make_table, page_header
from gui.theme import BORDER, CARD, DANGER, LINK, MUTED, ROLE_LABELS, SUCCESS, TEXT, font

# Plain-language summary of the controls, shown on every dashboard.
PROTECTION_POINTS = [
    (
        "Confidentiality",
        "Each file has its own random 256-bit key (AES-256-GCM). That key is wrapped with a key "
        "derived from your password (Argon2id) and is never stored unwrapped.",
    ),
    ("Integrity", "Downloads are released only after the GCM tag and the SHA-256 hash both match."),
    (
        "Access control",
        "Every action is checked by the backend against your role and file ownership.",
    ),
    ("Accountability", "Security events are written to an HMAC-chained audit log."),
]


class DashboardPage(Page):
    """Summary for the signed-in user. Admin/Auditor also see a live audit-chain check."""

    def __init__(self, master, gui, shell):
        super().__init__(master, gui, shell)
        self.info = gui.info or {}
        self.can_view_audit = bool(self.info.get("can", {}).get("view_audit"))
        page_header(
            self,
            f"Welcome, {self.info.get('username', '')}",
            f"Signed in as {ROLE_LABELS.get(self.info.get('role', ''), '')}",
        )
        self.banner = Banner(self)
        files = self.call(lambda: gui.app.list_files(self.token), self.banner)
        if files is None:
            return  # error already shown (or the session ended)
        self._build_stat_cards(files)
        lower = ctk.CTkFrame(self, fg_color="transparent")
        lower.pack(fill="both", expand=True, pady=(18, 0))
        lower.grid_columnconfigure(0, weight=3)
        lower.grid_columnconfigure(1, weight=2)
        lower.grid_rowconfigure(0, weight=1)
        self._build_activity_table(lower)
        self._build_protection_panel(lower)

    def _build_stat_cards(self, files: list[dict]) -> None:
        """Four cards: accessible files, verified, failed, and audit chain or session."""
        verified = sum(1 for f in files if f["integrity"] == "Verified")
        failed = sum(1 for f in files if f["integrity"] == "FAILED")
        scope = "all users" if self.info.get("list_scope") == "all" else "you own"
        grid = ctk.CTkFrame(self, fg_color="transparent")
        grid.pack(fill="x")
        for i in range(4):
            grid.grid_columnconfigure(i, weight=1, uniform="stats")
        cards = [
            StatCard(grid, "Accessible files", str(len(files)), f"Files {scope}"),
            StatCard(
                grid,
                "Verified on last download",
                str(verified),
                "AES-GCM tag + SHA-256 checked",
                SUCCESS if verified else TEXT,
            ),
            StatCard(
                grid,
                "Integrity failures",
                str(failed),
                "Last download blocked" if failed else "None recorded",
                DANGER if failed else TEXT,
            ),
            self._audit_or_session_card(grid),
        ]
        for i, card in enumerate(cards):
            if card is not None:
                card.grid(
                    row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0 if i == 3 else 6)
                )

    def _audit_or_session_card(self, grid) -> StatCard | None:
        """Admin/Auditor: verify the audit chain now (real result). Others: session info."""
        if not self.can_view_audit:
            return StatCard(
                grid,
                "Session",
                "Active",
                f"Expires after {SESSION_IDLE_TIMEOUT // 60} min idle",
                SUCCESS,
            )
        status = self.call(lambda: self.gui.app.verify_audit_log(self.token), self.banner)
        if status is None:
            return None
        if not status.ok:
            self.banner.show(
                f"Audit log verification failed: {status.reason} "
                f"(record {status.first_bad_seq}).",
                "danger",
            )
        return StatCard(
            grid,
            "Audit chain",
            "Intact" if status.ok else "TAMPERED",
            f"{status.checked} records verified" if status.ok else status.reason,
            SUCCESS if status.ok else DANGER,
        )

    def _build_activity_table(self, parent) -> None:
        """Recent events: everyone's for Admin/Auditor, only the user's own otherwise."""
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.grid(row=0, column=0, sticky="nsew", padx=(0, 9))
        title = "All recent security events" if self.can_view_audit else "Your recent activity"
        ctk.CTkLabel(frame, text=title, font=font(15, "bold"), text_color=TEXT, anchor="w").pack(
            fill="x", pady=(0, 8)
        )
        tree = make_table(
            frame,
            [
                ("time", "Time", 140),
                ("user", "User", 90),
                ("event", "Event", 110),
                ("outcome", "Outcome", 100),
            ],
            height=9,
        )
        rows = self.call(lambda: self.gui.app.recent_activity(self.token, limit=12), self.banner)
        for r in rows or []:
            tag = {"success": "success", "integrity_failure": "danger"}.get(r["outcome"], "warning")
            tree.insert(
                "",
                "end",
                tags=(tag,),
                values=(fmt_ts(r["ts"]), r["user"], r["action"], r["outcome"]),
            )

    def _build_protection_panel(self, parent) -> None:
        """Static explanation of the controls plus the real upload policy values."""
        panel = ctk.CTkFrame(
            parent, fg_color=CARD, corner_radius=12, border_width=1, border_color=BORDER
        )
        panel.grid(row=0, column=1, sticky="nsew", padx=(9, 0))
        ctk.CTkLabel(
            panel,
            text="How your files are protected",
            font=font(15, "bold"),
            text_color=TEXT,
            anchor="w",
        ).pack(fill="x", padx=16, pady=(14, 6))
        policy = self.gui.app.policy()
        upload_rule = (
            f"Max {policy['max_file_mib']} MiB; " f"types: {', '.join(policy['allowed_types'])}."
        )
        for title, text in PROTECTION_POINTS + [("Upload policy", upload_rule)]:
            ctk.CTkLabel(
                panel, text=title, font=font(12, "bold"), text_color=LINK, anchor="w"
            ).pack(fill="x", padx=16, pady=(6, 0))
            ctk.CTkLabel(
                panel,
                text=text,
                font=font(11),
                text_color=MUTED,
                anchor="w",
                justify="left",
                wraplength=330,
            ).pack(fill="x", padx=16)

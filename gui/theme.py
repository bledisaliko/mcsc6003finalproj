"""Visual theme for the FileSecure GUI (presentation layer).

Every colour, font and display label used by the interface is defined here,
so the look of the application can be changed in one place. Nothing in this
module affects security behaviour.
"""

from __future__ import annotations

import sys

import customtkinter as ctk

# Colour palette (dark navy theme).
BG = "#0B1220"  # window background
PANEL = "#111A2B"  # sidebar
CARD = "#17223A"  # cards, tables, dialogs
CARD_ALT = "#1D2A45"  # inputs, selected navigation item
BORDER = "#26344F"
TEXT = "#E6EDF7"
MUTED = "#8E9DB8"  # secondary text
PRIMARY = "#2F6FEB"  # primary actions
PRIMARY_HOVER = "#2559C6"
SUCCESS = "#22A06B"  # verified / success
WARNING = "#E0A526"  # denied / validation problems
DANGER = "#E5484D"  # integrity failures / destructive actions
DANGER_HOVER = "#C23A3F"
NEUTRAL_BTN = "#24324F"
NEUTRAL_HOVER = "#2E3E60"
LINK = "#7FA7FF"  # links and section titles

FONT_FAMILY = "Segoe UI" if sys.platform.startswith("win") else "DejaVu Sans"

ROLE_LABELS = {"admin": "Administrator", "user": "Standard User", "auditor": "Read-Only / Auditor"}
ROLE_COLORS = {"admin": "#8B5CF6", "user": PRIMARY, "auditor": "#0EA5A4"}

# Filter choices offered by the audit viewer (values match audit_log.action/outcome).
AUDIT_EVENTS = [
    "All",
    "login",
    "logout",
    "lockout",
    "register",
    "session_expired",
    "upload",
    "download",
    "delete",
    "list",
    "view_audit",
    "verify_audit",
    "create_user",
    "set_role",
    "unlock_user",
    "bootstrap_admin",
    "manage_users",
]
AUDIT_OUTCOMES = [
    "All",
    "success",
    "failure",
    "denied",
    "locked",
    "integrity_failure",
    "cleanup_failure",
]


def font(size: int = 13, weight: str = "normal") -> ctk.CTkFont:
    """Return a CTkFont in the application font family."""
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)

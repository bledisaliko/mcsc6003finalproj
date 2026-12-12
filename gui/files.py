"""File list and upload pages (presentation layer).

Download and delete buttons are shown according to the role, but the backend
(``FileService`` via ``AuthService.require_permission``) decides every
request, including ownership. A download is only written to disk after the
backend has verified the AES-GCM tag and the SHA-256 hash.
"""

from __future__ import annotations

from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any

import customtkinter as ctk

from file_service import AuthError
from gui.components import (
    Banner,
    Page,
    ShieldLogo,
    danger_button,
    entry,
    fmt_ts,
    human_size,
    make_table,
    page_header,
    primary_button,
    secondary_button,
)
from gui.theme import BORDER, CARD, MUTED, TEXT, font


class FilesPage(Page):
    """Permission-filtered file list with search, download and delete."""

    def __init__(self, master, gui, shell, message: tuple[str, str] | None = None):
        super().__init__(master, gui, shell)
        info = gui.info or {}
        can = info.get("can", {})
        scope = (
            "Metadata for every user's files"
            if info.get("list_scope") == "all"
            else "Files you own"
        )
        page_header(self, shell.files_page_name(), scope + " · stored encrypted in the vault")
        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.pack(fill="x", pady=(0, 12))
        self.search = entry(bar, "Search by name, type or owner", width=300)
        self.search.pack(side="left")
        self.search.bind("<KeyRelease>", lambda _e: self.render())
        secondary_button(bar, "Refresh", self.refresh, width=90).pack(side="left", padx=(8, 0))
        if can.get("delete"):
            danger_button(bar, "Delete", self.delete, width=90).pack(side="right")
        if can.get("download"):
            primary_button(bar, "Download", self.download, width=110).pack(
                side="right", padx=(0, 8)
            )
        if can.get("upload"):
            secondary_button(bar, "Upload…", lambda: shell.open("Upload File"), width=100).pack(
                side="right", padx=(0, 8)
            )
        self.banner = Banner(self)
        self.tree = make_table(
            self,
            [
                ("name", "File name", 230),
                ("size", "Size", 80),
                ("type", "Type", 60),
                ("owner", "Owner", 100),
                ("uploaded", "Uploaded", 150),
                ("integrity", "Last verification", 170),
            ],
        )
        self.tree.bind("<Double-1>", lambda _e: self.download() if can.get("download") else None)
        self.empty = ctk.CTkLabel(
            self.tree.frame,
            text="No files yet.\nUpload a file to store it encrypted.",
            font=font(14),
            text_color=MUTED,
            fg_color=CARD,
        )
        self.files: list[dict[str, Any]] = []
        if message:
            self.banner.show(*message)
        self.refresh()

    def refresh(self) -> None:
        files = self.call(lambda: self.gui.app.list_files(self.token), self.banner)
        if files is not None:
            self.files = files
            self.render()

    def render(self) -> None:
        """Redraw the table from the cached list, applying the search filter."""
        q = self.search.get().strip().lower()
        self.tree.delete(*self.tree.get_children())
        shown = 0
        for f in self.files:
            hay = f"{f['original_name']} {f['file_type']} {f['owner']}".lower()
            if q and q not in hay:
                continue
            tag = {"Verified": "success", "FAILED": "danger"}.get(f["integrity"], "muted")
            label = f["integrity"] + (
                f" · {fmt_ts(f['integrity_ts'])[5:]}" if f["integrity_ts"] else ""
            )
            self.tree.insert(
                "",
                "end",
                iid=f["file_id"],
                tags=(tag,),
                values=(
                    f["original_name"],
                    human_size(f["size"]),
                    f["file_type"],
                    f["owner"],
                    fmt_ts(f["created_at"]),
                    label,
                ),
            )
            shown += 1
        if shown == 0:
            self.empty.configure(
                text=(
                    "No files match your search."
                    if q and self.files
                    else "No files yet.\nUpload a file to store it encrypted."
                )
            )
            self.empty.place(relx=0.5, rely=0.5, anchor="center")
        else:
            self.empty.place_forget()

    def selected(self) -> dict[str, Any] | None:
        sel = self.tree.selection()
        if not sel:
            self.banner.show("Select a file first.", "info")
            return None
        return next((f for f in self.files if f["file_id"] == sel[0]), None)

    def download(self) -> None:
        """Ask for a destination, then download on a worker thread.

        The backend writes the file only after AES-GCM and SHA-256 verification;
        an ``IntegrityFailure`` produces the red security warning instead.
        """
        f = self.selected()
        if not f:
            return
        dest = filedialog.asksaveasfilename(
            parent=self.gui,
            title="Save decrypted file as",
            initialfile=f["original_name"],
            defaultextension="." + str(f["file_type"]),
        )
        if not dest:
            return
        self.banner.show(f"Verifying and decrypting {f['original_name']}…", "info")

        def done(path, error):
            if error:
                self.gui.handle_error(error, self.banner)
            else:
                self.banner.show(
                    f"Integrity verified (AES-GCM tag and SHA-256 match). Saved to {path}",
                    "success",
                )
            if self.winfo_exists() and not isinstance(error, AuthError):
                self.refresh()

        self.gui.run_async(lambda: self.gui.app.download_file(self.token, f["file_id"], dest), done)

    def delete(self) -> None:
        """Confirm, then delete through the backend (which re-checks permission)."""
        f = self.selected()
        if not f:
            return
        if not messagebox.askyesno(
            "Delete file",
            f"Delete '{f['original_name']}' (owner: {f['owner']})?\n\nThe encrypted file "
            "and its metadata will be removed from the vault. This cannot be undone.",
            icon="warning",
            parent=self.gui,
        ):
            return
        if self.call(
            lambda: self.gui.app.delete_file(self.token, f["file_id"]) or True, self.banner
        ):
            self.banner.show(f"Deleted '{f['original_name']}'.", "success")
            self.refresh()


# ------------------------------------------------------------------- upload
class UploadPage(Page):
    """Pick a file and send it to ``FileService.upload_file``."""

    def __init__(self, master, gui, shell):
        super().__init__(master, gui, shell)
        policy = gui.app.policy()
        page_header(
            self,
            "Upload File",
            "Files are validated, encrypted with AES-256-GCM and hashed with "
            "SHA-256 before they are stored.",
        )
        self.banner = Banner(self)
        zone = ctk.CTkFrame(
            self, fg_color=CARD, corner_radius=14, border_width=2, border_color=BORDER
        )
        zone.pack(fill="x")
        ShieldLogo(zone, 56, CARD).pack(pady=(26, 6))
        self.chosen = ctk.CTkLabel(
            zone, text="No file selected", font=font(16, "bold"), text_color=TEXT
        )
        self.chosen.pack()
        self.detail = ctk.CTkLabel(
            zone,
            text=f"Allowed: {', '.join(policy['allowed_types'])} · "
            f"max {policy['max_file_mib']} MiB",
            font=font(12),
            text_color=MUTED,
        )
        self.detail.pack(pady=(4, 14))
        row = ctk.CTkFrame(zone, fg_color="transparent")
        row.pack(pady=(0, 26))
        secondary_button(row, "Choose file…", self.choose, width=150).pack(side="left", padx=6)
        self.upload_btn = primary_button(
            row, "Encrypt & upload", self.upload, width=170, state="disabled"
        )
        self.upload_btn.pack(side="left", padx=6)
        self.result = ctk.CTkFrame(
            self, fg_color=CARD, corner_radius=12, border_width=1, border_color=BORDER
        )
        self.path: str | None = None

    def choose(self) -> None:
        """Open the Windows file picker and show the chosen file's size and type."""
        path = filedialog.askopenfilename(parent=self.gui, title="Choose a file to protect")
        if not path:
            return
        self.path = path
        p = Path(path)
        try:
            size = human_size(p.stat().st_size)
        except OSError:
            size = "?"
        self.chosen.configure(text=p.name)
        self.detail.configure(text=f"{size} · type: {p.suffix.lstrip('.').lower() or 'none'}")
        self.upload_btn.configure(state="normal")
        self.banner.hide()

    def upload(self) -> None:
        """Upload on a worker thread and show the real result (file id, SHA-256)."""
        if not self.path:
            return
        path = self.path
        self.upload_btn.configure(state="disabled", text="Encrypting…")

        def done(meta, error):
            if not self.winfo_exists():
                return
            self.upload_btn.configure(state="normal", text="Encrypt & upload")
            if error:
                self.gui.handle_error(error, self.banner)
                return
            self.banner.show(
                f"'{meta['original_name']}' was encrypted and stored in the vault.", "success"
            )
            for w in self.result.winfo_children():
                w.destroy()
            self.result.pack(fill="x", pady=(14, 0))
            ctk.CTkLabel(
                self.result,
                text="Upload result",
                font=font(14, "bold"),
                text_color=TEXT,
                anchor="w",
            ).pack(fill="x", padx=16, pady=(12, 4))
            for k, v in (
                ("File", meta["original_name"]),
                ("Size", human_size(meta["size"])),
                ("File ID", meta["file_id"]),
                ("SHA-256", meta["sha256"]),
                ("Encryption", "AES-256-GCM, per-file key wrapped with your session key"),
            ):
                line = ctk.CTkFrame(self.result, fg_color="transparent")
                line.pack(fill="x", padx=16, pady=1)
                ctk.CTkLabel(
                    line, text=k, width=90, anchor="w", font=font(12, "bold"), text_color=MUTED
                ).pack(side="left")
                ctk.CTkLabel(line, text=v, anchor="w", font=font(12), text_color=TEXT).pack(
                    side="left"
                )
            secondary_button(
                self.result,
                "View files",
                lambda: self.shell.open(self.shell.files_page_name()),
                width=120,
            ).pack(anchor="w", padx=16, pady=(8, 14))
            self.path = None
            self.upload_btn.configure(state="disabled")

        self.gui.run_async(lambda: self.gui.app.upload_file(self.token, path), done)

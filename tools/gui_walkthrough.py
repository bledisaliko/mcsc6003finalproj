"""Automated GUI walkthrough + screenshot capture (verification harness).

Drives the real FileSecure GUI and backend in a throwaway data directory and
saves screenshots of each screen. File dialogs and confirmation boxes are
answered programmatically; everything else (widgets, backend calls, crypto,
audit) is the real application.

    python tools/gui_walkthrough.py OUT_DIR           (needs a display; on Linux run under xvfb-run)

Screenshots use ImageMagick ``import`` on X11, or Pillow ImageGrab on Windows.
Exit code 0 only if every check passed.
"""

from __future__ import annotations

import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tkinter import filedialog, messagebox  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from app_context import build_app  # noqa: E402
from auth import SESSION_IDLE_TIMEOUT  # noqa: E402
from gui.app import FileSecureGUI  # noqa: E402
from gui.auth_screens import LoginScreen, RegisterScreen, SetupScreen  # noqa: E402
from gui.shell import MainShell  # noqa: E402

# Short aliases used throughout this script.
G = SimpleNamespace(FileSecureGUI=FileSecureGUI, SetupScreen=SetupScreen, LoginScreen=LoginScreen,
                    RegisterScreen=RegisterScreen, MainShell=MainShell,
                    SESSION_IDLE_TIMEOUT=SESSION_IDLE_TIMEOUT)

OUT = Path(sys.argv[1] if len(sys.argv) > 1 else "screenshots").resolve()
OUT.mkdir(parents=True, exist_ok=True)
TMP = Path(tempfile.mkdtemp(prefix="fs_walk_"))
ADMIN_PW, USER_PW, AUD_PW = "Adm1n-Passphrase!", "Us3r-Passphrase!", "Aud1t-Passphrase!"
results: list[tuple[str, bool, str]] = []
errors_shown: list[str] = []

# Answer modal dialogs without blocking the event loop.
messagebox.askyesno = lambda *a, **k: True
messagebox.showerror = lambda title, text, **k: errors_shown.append(text)
messagebox.showwarning = lambda title, text, **k: errors_shown.append(text)
NEXT_SAVE: list[str] = []
filedialog.asksaveasfilename = lambda **k: NEXT_SAVE.pop(0) if NEXT_SAVE else ""


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f" - {detail}" if detail else ""), flush=True)


def shot(win, name: str) -> None:
    win.update_idletasks()
    win.update()
    path = OUT / f"{name}.png"
    if sys.platform.startswith("win"):
        from PIL import ImageGrab

        x, y = win.winfo_rootx(), win.winfo_rooty()
        ImageGrab.grab(bbox=(x, y, x + win.winfo_width(), y + win.winfo_height())).save(path)
    else:
        subprocess.run(["import", "-window", "root", str(path)], check=True)
    print("  screenshot", path.name, flush=True)


def type_into(entry, text: str) -> None:
    entry.delete(0, "end")
    entry.insert(0, text)


def main() -> int:
    samples = TMP / "samples"
    samples.mkdir()
    report = samples / "quarterly_report.txt"
    report.write_text(
        "FileSecure synthetic quarterly report\nRevenue: 123,456\nConfidential demo content.\n" * 20
    )
    tamper = samples / "tamper_test.txt"
    tamper.write_text("Disposable file for the tampering demonstration.\n")
    downloads = TMP / "downloads"
    downloads.mkdir()

    app = build_app(TMP / "data")
    win = G.FileSecureGUI(app)
    win.geometry("1200x800+0+0")
    steps = []

    def step(fn, delay=700):
        steps.append((fn, delay))

    def wait_for(cond, then, timeout=20.0):
        start = time.time()

        def poll():
            if cond():
                then()
            elif time.time() - start > timeout:
                check("timeout waiting for async operation", False)
                run_next()
            else:
                win.after(100, poll)

        poll()

    def run_next():
        if not steps:
            finish()
            return
        fn, delay = steps.pop(0)
        win.after(delay, lambda: fn())

    # 1. First-run setup
    def s_setup():
        check("first-run setup screen shown", isinstance(win.screen, G.SetupScreen))
        shot(win, "01_first_run_setup")
        sc = win.screen
        type_into(sc.username, "sysadmin")
        type_into(sc.password, ADMIN_PW)
        type_into(sc.confirm, ADMIN_PW)
        sc.submit()
        wait_for(lambda: isinstance(win.screen, G.LoginScreen), run_next)

    step(s_setup, 1500)

    # 2. Login screen + invalid credentials
    def s_bad_login():
        shot(win, "02_login")
        sc = win.screen
        type_into(sc.username, "sysadmin")
        type_into(sc.password, "Wrong-Password-1!")
        sc.submit()
        wait_for(
            lambda: "Invalid" in sc.status.cget("text"),
            lambda: (
                check("invalid credentials rejected with generic message", True),
                shot(win, "03_login_invalid"),
                run_next(),
            ),
        )

    step(s_bad_login)

    # 3. Registration with policy feedback, then valid registration
    def s_register():
        win.show(G.RegisterScreen)
        sc = win.screen
        type_into(sc.username, "alice")
        type_into(sc.password, "short")
        sc.update_policy()
        shot(win, "04_registration_policy_feedback")
        check("password policy feedback shown", "at least" in sc.policy.cget("text"))
        type_into(sc.password, USER_PW)
        type_into(sc.confirm, USER_PW)
        sc.update_policy()
        sc.submit()
        wait_for(
            lambda: isinstance(win.screen, G.LoginScreen),
            lambda: (
                check(
                    "registration succeeded and returned to login",
                    "Standard User" in win.screen.status.cget("text"),
                ),
                shot(win, "05_registration_success"),
                run_next(),
            ),
        )

    step(s_register)

    def login(user, pw, then):
        sc = win.screen if isinstance(win.screen, G.LoginScreen) else None
        if sc is None:
            win.show(G.LoginScreen)
            sc = win.screen
        type_into(sc.username, user)
        type_into(sc.password, pw)
        sc.submit()
        wait_for(lambda: isinstance(win.screen, G.MainShell), then)

    # 4. Standard user dashboard, empty files, upload, list, download
    def s_alice():
        def after():
            check("standard user dashboard", win.info["role"] == "user")
            check(
                "user nav hides audit and admin",
                set(win.screen.nav) == {"Dashboard", "My Files", "Upload File"},
            )
            shot(win, "06_dashboard_standard_user")
            win.screen.open("My Files")
            win.update()
            check("empty file list state shown", win.screen.current.empty.winfo_ismapped())
            shot(win, "07_files_empty_state")
            run_next()

        login("alice", USER_PW, after)

    step(s_alice)

    def upload(path: Path, shot_name: str | None):
        win.screen.open("Upload File")
        page = win.screen.current
        page.path = str(path)
        page.chosen.configure(text=path.name)
        page.upload_btn.configure(state="normal")
        page.upload()
        wait_for(
            lambda: page.winfo_exists() and page.result.winfo_ismapped(),
            lambda: (
                check(f"upload {path.name}", True),
                shot(win, shot_name) if shot_name else None,
                run_next(),
            ),
        )

    step(lambda: upload(report, "08_upload_success"))
    step(lambda: upload(tamper, None))

    def s_download():
        win.screen.open("My Files")
        page = win.screen.current
        shot(win, "09_file_management")
        fid = next(f["file_id"] for f in page.files if f["original_name"] == report.name)
        page.tree.selection_set(fid)
        dest = downloads / report.name
        NEXT_SAVE.append(str(dest))
        page.download()
        wait_for(
            lambda: dest.exists() and "Integrity verified" in page.banner.label.cget("text"),
            lambda: (
                check(
                    "download content matches original", dest.read_bytes() == report.read_bytes()
                ),
                shot(win, "10_download_verified"),
                run_next(),
            ),
        )

    step(s_download)

    def s_vault_hexdump():
        rec = next(r for r in app.db.list_file_records() if r["original_name"] == report.name)
        blob = app.vault.path_for(rec["storage_id"]).read_bytes()
        check("vault blob is not plaintext", b"Revenue" not in blob and blob != report.read_bytes())
        render_hexdump(
            report.read_bytes(), blob, rec["storage_id"], OUT / "11_vault_ciphertext_on_disk.png"
        )
        run_next()

    step(s_vault_hexdump, 200)

    def s_tamper():
        rec = next(r for r in app.db.list_file_records() if r["original_name"] == tamper.name)
        p = app.vault.path_for(rec["storage_id"])
        data = bytearray(p.read_bytes())
        data[5] ^= 0xFF  # simulate an attacker editing the vault blob
        p.write_bytes(bytes(data))
        page = win.screen.current
        page.refresh()
        page.tree.selection_set(rec["file_id"])
        dest = downloads / tamper.name
        NEXT_SAVE.append(str(dest))
        page.download()
        wait_for(
            lambda: "SECURITY WARNING" in page.banner.label.cget("text"),
            lambda: (
                check("tampered file blocked, no plaintext written", not dest.exists()),
                check(
                    "integrity warning dialog raised", any("integrity" in e for e in errors_shown)
                ),
                shot(win, "12_integrity_failure_blocked"),
                run_next(),
            ),
        )

    step(s_tamper)

    # 5. Admin: denied download of another user's file, user management, audit viewer
    def s_admin():
        win.logout()

        def after():
            check(
                "admin nav includes audit + user management",
                {"Audit Logs", "User Management"} <= set(win.screen.nav),
            )
            shot(win, "13_dashboard_administrator")
            win.screen.open("All Files")
            page = win.screen.current
            fid = next(f["file_id"] for f in page.files if f["original_name"] == report.name)
            page.tree.selection_set(fid)
            NEXT_SAVE.append(str(downloads / "admin_attempt.txt"))
            page.download()
            wait_for(
                lambda: "Access denied" in page.banner.label.cget("text"),
                lambda: (
                    check(
                        "admin denied decrypting another user's file",
                        not (downloads / "admin_attempt.txt").exists(),
                    ),
                    shot(win, "14_unauthorized_operation_denied"),
                    run_next(),
                ),
            )

        login("sysadmin", ADMIN_PW, after)

    step(s_admin)

    def s_users():
        win.screen.open("User Management")
        page = win.screen.current
        type_into(page.new_user, "carol")
        type_into(page.new_pw, AUD_PW)
        page.new_role.set("auditor")
        page.create()
        wait_for(
            lambda: "Created 'carol'" in page.banner.label.cget("text"),
            lambda: (
                check(
                    "admin created auditor account",
                    app.db.get_user_by_username("carol")["role"] == "auditor",
                ),
                shot(win, "15_user_management"),
                run_next(),
            ),
        )

    step(s_users)

    def s_audit():
        win.screen.open("Audit Logs")
        page = win.screen.current
        page.verify()
        check("audit chain verified intact", "intact" in page.banner.label.cget("text"))
        shot(win, "16_audit_log_viewer")
        page.outcome.set("integrity_failure")
        page.refresh()
        check("audit filter shows integrity failure", len(page.tree.get_children()) >= 1)
        shot(win, "17_audit_filter_integrity_failures")
        run_next()

    step(s_audit)

    # 6. Auditor view
    def s_auditor():
        win.logout()

        def after():
            check(
                "auditor nav is read-only",
                "Upload File" not in win.screen.nav
                and "User Management" not in win.screen.nav
                and "Audit Logs" in win.screen.nav,
            )
            shot(win, "18_dashboard_auditor")
            win.screen.open("All Files")
            check("auditor sees metadata for all files", len(win.screen.current.files) == 2)
            shot(win, "19_auditor_files_read_only")
            run_next()

        login("carol", AUD_PW, after)

    step(s_auditor)

    def s_audit_tamper():
        conn = sqlite3.connect(app.paths.db_file)
        conn.execute(
            "UPDATE audit_log SET outcome = 'success' WHERE action = 'login' AND outcome = 'failure'"
        )
        conn.commit()
        conn.close()
        win.screen.open("Audit Logs")
        page = win.screen.current
        page.verify()
        check(
            "audit tampering detected in GUI",
            "TAMPERING DETECTED" in page.banner.label.cget("text"),
        )
        shot(win, "20_audit_tampering_detected")
        run_next()

    step(s_audit_tamper)

    # 7. Resize, then session expiry
    def s_resize():
        win.geometry("980x660+0+0")
        win.update()
        shot(win, "21_minimum_window_size")
        win.geometry("1200x800+0+0")
        run_next()

    step(s_resize)

    def s_expiry():
        real_clock = app.auth.clock
        app.auth.clock = lambda: real_clock() + G.SESSION_IDLE_TIMEOUT + 60
        win.last_activity -= G.SESSION_IDLE_TIMEOUT + 60
        win._watchdog()
        check(
            "expired session returns to login",
            isinstance(win.screen, G.LoginScreen) and "expired" in win.screen.status.cget("text"),
        )
        shot(win, "22_session_expired")
        app.auth.clock = real_clock
        run_next()

    step(s_expiry)

    def s_lockout():
        sc = win.screen
        for _ in range(5):
            try:
                app.login("alice", "Wrong-Password-1!")
            except Exception:
                pass
        type_into(sc.username, "alice")
        type_into(sc.password, USER_PW)
        sc.submit()
        wait_for(
            lambda: "locked" in sc.status.cget("text"),
            lambda: (
                check("lockout message shown even with correct password", True),
                shot(win, "23_account_lockout"),
                run_next(),
            ),
        )

    step(s_lockout)

    def finish():
        win.on_close()

    win.after(300, run_next)
    win.mainloop()

    # 8. Restart: data and decryptability persist
    app2 = build_app(TMP / "data")
    try:
        app2.auth.users.update_user(
            app2.db.get_user_by_username("alice")["user_id"],
            {"failed_attempts": 0, "locked_until": None},
        )
        tok = app2.login("alice", USER_PW)
        fid = next(f["file_id"] for f in app2.list_files(tok) if f["original_name"] == report.name)
        out = downloads / "after_restart.txt"
        app2.download_file(tok, fid, str(out))
        check("restart: file still decrypts", out.read_bytes() == report.read_bytes())
    finally:
        app2.close()

    shutil.rmtree(TMP, ignore_errors=True)
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} GUI checks passed")
    (OUT / "gui_walkthrough_results.txt").write_text(
        "\n".join(
            ("PASS " if ok else "FAIL ") + n + (f" - {d}" if d else "") for n, ok, d in results
        )
        + f"\n\n{len(results) - len(failed)}/{len(results)} GUI checks passed\n"
    )
    return 0 if not failed else 1


def render_hexdump(plain: bytes, blob: bytes, storage_id: str, path: Path) -> None:
    from PIL import Image, ImageDraw, ImageFont

    def dump(b: bytes, n=8):
        lines = []
        for i in range(0, min(len(b), n * 16), 16):
            chunk = b[i : i + 16]
            hx = " ".join(f"{c:02x}" for c in chunk)
            asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
            lines.append(f"{i:08x}  {hx:<47}  {asc}")
        return lines

    lines = [
        "Original file (plaintext, outside the vault): quarterly_report.txt",
        *dump(plain),
        "",
        f"Stored in vault: vault/{storage_id}  ({len(blob)} bytes = plaintext + 16-byte GCM tag)",
        *dump(blob),
        "",
        "The vault holds AES-256-GCM ciphertext only; the file name, key and nonce are not in it.",
    ]
    try:
        f = ImageFont.truetype("DejaVuSansMono.ttf", 15)
    except OSError:
        f = ImageFont.load_default()
    img = Image.new("RGB", (1200, 26 * len(lines) + 40), "#0B1220")
    d = ImageDraw.Draw(img)
    for i, line in enumerate(lines):
        d.text(
            (20, 20 + 26 * i),
            line,
            font=f,
            fill="#E6EDF7" if not line.startswith(("Original", "Stored", "The")) else "#7FA7FF",
        )
    img.save(path)


if __name__ == "__main__":
    sys.exit(main())

"""Create an independent FileSecure demonstration environment.

    python setup_demo.py --data-dir demo_data

Creates (or reuses) the Administrator, then a Standard User and a
Read-Only/Auditor account through the real AuthService, and writes synthetic
sample documents to ./demo_samples. Passwords are typed at the prompt
(hidden); nothing is hard-coded or written to disk except the Argon2id hash.

Then start the app on the same data directory:

    python main.py --data-dir demo_data
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from app_context import build_app
from validation import password_problems

SAMPLES = {
    "project_plan.txt": "FileSecure demo - synthetic project plan\nMilestone 1: design\nMilestone 2: build\n",
    "budget_q4.csv": "item,amount\nlicences,1200\nhardware,3400\ntraining,800\n",
    "meeting_notes.md": "# Synthetic meeting notes\n\n- Reviewed access-control matrix\n- Agreed on demo script\n",
    "tamper_test.txt": "Disposable file for the tampering demonstration. Safe to corrupt.\n",
}


def ask_password(label: str, username: str) -> str:
    while True:
        pw = getpass.getpass(f"Password for {label} '{username}': ")
        problems = password_problems(pw, username)
        if problems:
            print("  -> " + "; ".join(problems))
            continue
        if getpass.getpass("Confirm password: ") != pw:
            print("  -> passwords do not match")
            continue
        return pw


def main(argv: list[str] | None = None) -> int:
    """Interactive creation of the three demo accounts and sample files."""
    parser = argparse.ArgumentParser(description="Create FileSecure demo accounts and sample files")
    parser.add_argument("--data-dir", required=True, help="data directory for the demo environment")
    parser.add_argument(
        "--samples-dir", default="demo_samples", help="where to write synthetic sample files"
    )
    args = parser.parse_args(argv)

    app = build_app(args.data_dir)
    try:
        if app.needs_admin_bootstrap():
            admin_name = input("Administrator username [demo.admin]: ").strip() or "demo.admin"
            admin_pw = ask_password("Administrator", admin_name)
            app.bootstrap_admin(admin_name, admin_pw)
            print(f"Created Administrator '{admin_name}'.")
        else:
            admin_name = input("An administrator exists. Administrator username: ").strip()
            admin_pw = getpass.getpass(f"Password for '{admin_name}': ")
        token = app.login(admin_name, admin_pw)

        for role, label, default in (
            ("user", "Standard User", "demo.user"),
            ("auditor", "Auditor", "demo.auditor"),
        ):
            name = input(f"{label} username [{default}]: ").strip() or default
            if app.db.get_user_by_username(name.lower()):
                print(f"'{name}' already exists; skipped.")
                continue
            app.create_user(token, name, ask_password(label, name), role)
            print(f"Created {label} '{name}'.")
        app.logout(token)
    except Exception as exc:  # show a safe message only
        print("Setup failed:", app.error_message(exc), file=sys.stderr)
        return 1
    finally:
        app.close()

    out = Path(args.samples_dir)
    out.mkdir(parents=True, exist_ok=True)
    for name, text in SAMPLES.items():
        (out / name).write_text(text, encoding="utf-8")
    print(f"Synthetic sample files written to {out.resolve()}")
    print(f"Start the app with:  python main.py --data-dir {args.data_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

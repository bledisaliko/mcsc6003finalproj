"""FileSecure application entry point.

    python main.py                    # data in %LOCALAPPDATA%\\FileSecure (Windows)
    python main.py --data-dir DIR     # separate data directory (demo / testing)

On first run with no administrator, the GUI shows a one-time setup screen
that calls ``AuthService.bootstrap_admin``. No credentials are built in.
"""

from __future__ import annotations

import argparse
import logging
import sys

from config import APP_NAME, APP_VERSION, ensure_paths


def configure_logging(log_file) -> None:
    # Diagnostic log only: module names, warnings and errors. Services never
    # pass passwords, tokens, keys or file contents to the logger.
    logging.basicConfig(
        filename=str(log_file),
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, prepare data folders and logging, build the app, run the GUI."""
    parser = argparse.ArgumentParser(
        prog=APP_NAME, description=f"{APP_NAME} {APP_VERSION} secure file storage"
    )
    parser.add_argument(
        "--data-dir", help="application data directory (default: per-user app data folder)"
    )
    args = parser.parse_args(argv)

    paths = ensure_paths(args.data_dir)
    configure_logging(paths.log_file)
    log = logging.getLogger("filesecure")
    log.info("starting %s %s (data dir: %s)", APP_NAME, APP_VERSION, paths.root)

    from app_context import build_app  # imported after logging is configured
    from gui import FileSecureGUI

    try:
        app = build_app(paths.root)
    except Exception:
        log.exception("startup failed")
        try:
            from tkinter import messagebox

            messagebox.showerror(
                APP_NAME,
                "FileSecure could not open its data directory or database.\n"
                f"See the log file in:\n{paths.logs_dir}",
            )
        except Exception:
            print("FileSecure could not start; see", paths.log_file, file=sys.stderr)
        return 1

    window = FileSecureGUI(app)
    window.mainloop()
    log.info("exited cleanly")
    return 0


if __name__ == "__main__":
    sys.exit(main())

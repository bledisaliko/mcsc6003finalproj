"""Application configuration and data-directory layout for FileSecure.

Persistent data never lives next to the executable or inside PyInstaller's
temporary extraction folder. Default locations:

- Windows: %LOCALAPPDATA%\\FileSecure\\
- Other:   ~/.local/share/FileSecure/

Override with the ``FILESECURE_DATA_DIR`` environment variable or the
``--data-dir`` command-line option (used for testing and demos).

Layout (kept separate on purpose):

    db/filesecure.db     SQLite metadata, users, audit rows
    vault/               ciphertext blobs only
    keys/audit.key       HMAC key for the audit chain (not in the DB)
    keys/audit.head      last audit sequence number + MAC (truncation anchor)
    logs/filesecure.log  diagnostic log (no secrets)
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "FileSecure"
APP_VERSION = "1.0.0"
ENV_DATA_DIR = "FILESECURE_DATA_DIR"


@dataclass(frozen=True)
class AppPaths:
    """Locations of the database, vault, key and log folders."""

    root: Path
    db_dir: Path
    vault_dir: Path
    keys_dir: Path
    logs_dir: Path

    @property
    def db_file(self) -> Path:
        return self.db_dir / "filesecure.db"

    @property
    def audit_key_file(self) -> Path:
        return self.keys_dir / "audit.key"

    @property
    def audit_head_file(self) -> Path:
        return self.keys_dir / "audit.head"

    @property
    def log_file(self) -> Path:
        return self.logs_dir / "filesecure.log"


def default_data_root() -> Path:
    """Data folder: FILESECURE_DATA_DIR, else per-user app data."""
    env = os.environ.get(ENV_DATA_DIR)
    if env:
        return Path(env).expanduser()
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    return Path.home() / ".local" / "share" / APP_NAME


def _restrict(path: Path) -> None:
    # POSIX: owner-only. On Windows, %LOCALAPPDATA% already carries a
    # per-user ACL; chmod there only affects the read-only flag.
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def ensure_paths(root: str | Path | None = None) -> AppPaths:
    """Create (if needed) and return the application data directories."""
    base = Path(root).expanduser() if root else default_data_root()
    paths = AppPaths(
        root=base,
        db_dir=base / "db",
        vault_dir=base / "vault",
        keys_dir=base / "keys",
        logs_dir=base / "logs",
    )
    for d in (paths.root, paths.db_dir, paths.vault_dir, paths.keys_dir, paths.logs_dir):
        d.mkdir(parents=True, exist_ok=True)
        _restrict(d)
    return paths


def resource_path(relative: str) -> Path:
    """Path to a bundled read-only resource (works from source and PyInstaller)."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative

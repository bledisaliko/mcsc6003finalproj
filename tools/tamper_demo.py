"""Demonstration helper: simulate an attacker corrupting a stored file or audit record.

Use only on a demo data directory and a disposable synthetic file.

    python tools/tamper_demo.py --data-dir demo_data --file tamper_test.txt
    python tools/tamper_demo.py --data-dir demo_data --audit

``--file`` flips one byte of that file's ciphertext in the vault (the next
download must fail integrity verification). ``--audit`` changes the outcome
of the oldest failed login to "success" directly in SQLite (the next
"Verify audit chain" must report tampering). Close FileSecure first.
"""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from config import ensure_paths  # noqa: E402
from validation import safe_vault_path  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--data-dir", required=True)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", help="original file name of the disposable file to corrupt")
    group.add_argument("--audit", action="store_true", help="modify one audit record")
    args = ap.parse_args()

    paths = ensure_paths(args.data_dir)
    conn = sqlite3.connect(paths.db_file)
    try:
        if args.file:
            row = conn.execute(
                "SELECT storage_id FROM files WHERE original_name = ? ORDER BY created_at DESC",
                (args.file,),
            ).fetchone()
            if not row:
                print("No stored file with that name.")
                return 1
            blob = safe_vault_path(paths.vault_dir, row[0])
            data = bytearray(blob.read_bytes())
            data[len(data) // 2] ^= 0xFF
            blob.write_bytes(bytes(data))
            print(
                f"Flipped one byte in {blob.name}. Download '{args.file}' now: it must be blocked."
            )
        else:
            row = conn.execute(
                "SELECT seq FROM audit_log WHERE action = 'login' AND outcome = 'failure' "
                "ORDER BY seq LIMIT 1"
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT seq FROM audit_log ORDER BY seq LIMIT 1 OFFSET 1"
                ).fetchone()
            if not row:
                print("Audit log is too short.")
                return 1
            conn.execute(
                "UPDATE audit_log SET outcome = 'success', details = 'edited' WHERE seq = ?",
                (row[0],),
            )
            conn.commit()
            print(
                f"Edited audit record #{row[0]}. Use 'Verify audit chain' now: it must report tampering."
            )
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

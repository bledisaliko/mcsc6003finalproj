# Bledar Saliko — Contribution (S1: GUI, Storage, Audit, Integration, Testing, Packaging)

## Contribution boundaries

| Area | Author |
|---|---|
| `auth.py`, `rbac.py`, `validation.py`, `docs/auth_access_control.md` (and the auth unit tests his document references) | Bilgehan Tugcu |
| `crypto.py`, `integrity.py`, `file_service.py`, `tests/test_crypto.py`, `test_file_service.py`, `test_integrity.py`, `docs/architecture.md` | Dumith Chequer Do Couto Bou Habib |
| Everything listed below | Bledar Saliko (S1) |
| Project proposal, `FileSecure_TEAM_TASKS.md` | Team |

**AI assistance disclosure:** Bledar's S1 work was produced with an AI coding assistant (Anthropic's Claude), working from Bledar's written specification and integration plan, and directed and reviewed by Bledar. The teammates' modules were inspected and reused, not rewritten. Disclose this as your course's AI-use policy requires.

## New files

| File | Purpose |
|---|---|
| `main.py` | Entry point: data directory, diagnostic logging, starts the GUI |
| `config.py` | Persistent data location (`%LOCALAPPDATA%\FileSecure`), folder layout, PyInstaller resource paths |
| `gui/` package | CustomTkinter interface: first-run setup, login, registration, dashboard, files, upload, audit viewer, user management, session watchdog. Started as one `gui.py`; split in the final phase into `theme`, `components`, `app`, `auth_screens`, `shell` and one module per page |
| `app_context.py` | Composition root wiring all modules; the single facade the GUI talks to |
| `database.py` | SQLite storage implementing `auth.UserStore` and `file_service.FileRecordStore`; schema, constraints, transactions |
| `storage.py` | Vault implementing `file_service.StorageService`; ciphertext blobs by generated id, atomic writes |
| `audit.py` | HMAC-SHA256 chained audit log implementing `record_event`; authorized viewer and chain verification |
| `setup_demo.py` | Creates an independent demo environment (accounts via the real services, synthetic files) |
| `tests/test_integration.py` | 46 end-to-end test cases (FT01–FT17, ST01–ST20 and storage checks) on the real stack |
| `tests/test_auth_supplemental.py`, `test_rbac_supplemental.py`, `test_validation_supplemental.py`, `supplemental_fakes.py` | Final phase: 190 independent unit test cases for Bilgehan's modules, written because his original test files are missing. They are **not** his tests |
| `tests/test_audit_failure_handling.py` | Final phase: 9 fault-injection tests for the audit and cleanup policy |
| `docs/CODE_GUIDE.md`, `docs/diagrams/` | Developer navigation guide; rendered diagrams |
| `tools/gui_walkthrough.py` | Automated GUI run that verifies 24 behaviours and captures screenshots |
| `tools/tamper_demo.py` | Demo helper that corrupts a vault blob or an audit record |
| `assets/filesecure.ico`, `.png` | App icon (generated shield) |
| `FileSecure.spec`, `build.bat`, `run.bat` | Packaging and launch |
| `requirements-dev.txt`, `.gitignore` | Dev tools; exclusion of secrets and runtime data |
| `README.md`, `TASK_PROGRESS.md`, `docs/*` (except the teammates' three documents and the proposal) | Documentation |

## Changes to existing files

| File (owner) | Change | Reason |
|---|---|---|
| `file_service.py` (Dumith) | `list_files` passes `user_id=None` to the store when `rbac.can_view_all_files(role)`; result includes `created_at`. 7 lines; original kept in `_baseline_original/`. | The RBAC matrix gives Admin and Auditor `list: all files`, but `list_files` always filtered by the caller, so they saw only their own files. Bilgehan documented this in `auth_access_control.md` §10. Dumith's 31 tests still pass. |
| `file_service.py` (Dumith), final phase | Replaced two silent `except: pass` blocks (Bandit B110). Audit-write failures are logged; successful upload/download/delete are fail-closed (rollback, no release, metadata restore); cleanup failures are logged and recorded as `orphan=<id>`; the download temp file is removed if writing fails. About 110 lines, mostly new helper methods (`_audit_required`, `_discard_ciphertext`, `_rollback_upload`) and comments; the encryption and verification steps were not changed. | The B110 findings concerned accountability, a project objective; reporting success for an unrecorded action contradicted the audit design. Dumith's 13 tests still pass; 9 new tests cover the failure paths. |
| `requirements.txt` (shared) | `cryptography` 44.0.2 → 51.0.1; added `customtkinter==5.2.2`; `pytest` moved to `requirements-dev.txt` (9.2.0). | pip-audit reported 10 advisories for cryptography 44.0.2 and 1 for pytest 8.3.5; all tests pass on the new versions; runtime and dev dependencies separated. |

No other teammate code was changed.

## Design decisions

1. **One facade for the GUI (`FileSecureApp`).** The GUI never imports the database or vault directly. Every protected call carries the session token into Bilgehan's `require_permission`, so the GUI cannot bypass authorization (complete mediation). Role-based hiding of buttons is cosmetic only.
2. **Storage implements the teammates' interfaces exactly.** `database.Database` matches `auth.UserStore` and `file_service.FileRecordStore` method-for-method; `storage.Vault` matches `StorageService`. No adapters or duplicated logic.
3. **Constant SQL only.** All statements are fixed strings with `?` parameters, including filters (`(? IS NULL OR col = ?)`) and updates (one fixed statement per allow-listed column). This removed five Bandit B608 findings instead of suppressing them.
4. **Vault paths only through `validation.safe_vault_path`**, reusing Bilgehan's containment check rather than writing a second one.
5. **Tamper-evident audit log.** HMAC-SHA256 chain with the key in `keys/` (separate from the DB), a head anchor to detect truncation, and numbering that continues past a gap so evidence survives later writes. The GUI's "Last verification" column and dashboard counts come from real audit records, never from placeholder values.
6. **Key persistence.** No master key; KEKs are re-derived from the password at login (Bilgehan's and Dumith's design), so files survive restarts without storing any key on disk. Verified by FT16/FT17.
7. **Session timeout in the GUI without extending sessions.** The watchdog only calls the backend after the GUI itself has been idle longer than the backend timeout, so the check cannot keep a session alive.
8. **Responsive GUI.** Argon2id and encryption run on a worker thread; results are applied on the Tk thread.
9. **First-run administrator** through `bootstrap_admin` (no built-in credentials); further privileged accounts only through User Management.
10. **Fail-closed audit for protected actions (final phase).** A success that cannot be recorded is undone or not released, while failure records stay best effort so they never hide the real error. Cleanup problems are logged by storage id and never involve keys or contents.
11. **GUI split by responsibility (final phase).** Theme, shared widgets, the window and session logic, and each page live in separate modules with no circular imports. The look and behaviour are unchanged: the screenshots match, and the walkthrough passes 24/24.

## Testing and analysis performed

- Final source (Linux): 275 test cases passed, 1 skipped, 0 failed; 24/24 GUI checks; Bandit 0 high / 0 medium / 1 low (documented false positive); pip-audit clean for runtime and dev requirements.
- Pre-refactor build on Windows 11 (run by Bledar): 76 passed / 1 skipped, 24/24 GUI checks, exe built and manually verified (upload, download, restart persistence).
- Windows re-verification of the final source is pending (`TEST_RESULTS.md` section 6).

# FileSecure — Code Guide

A practical map of the source code for whoever maintains FileSecure next. Names in `code` are real files, classes, functions and constants. Run the tests (`python -m pytest tests -v`) after every change.

## 1. Project map

| File / folder | Responsibility | Main classes / functions | Related to | Edit it when… |
|---|---|---|---|---|
| `main.py` | Entry point | `main`, `configure_logging` | `config`, `app_context`, `gui` | changing start-up options or logging |
| `config.py` | Data folder layout and bundled resources | `ensure_paths`, `AppPaths`, `default_data_root`, `resource_path` | every storage module | moving where data is stored |
| `app_context.py` | Wires all modules together; the only object the GUI talks to | `build_app`, `FileSecureApp` | everything | adding a GUI-facing operation |
| `auth.py` (Bilgehan) | Registration, Argon2id hashing, lockout, sessions, KEK derivation, permission checks | `AuthService` (`register`, `login`, `logout`, `validate_session`, `require_permission`, `bootstrap_admin`, `create_user`, `set_role`, `unlock_user`), `safe_error_message` | `rbac`, `validation`, `database`, `audit` | changing login, session or lockout policy |
| `rbac.py` (Bilgehan) | Role → permission matrix, deny by default | `Role`, `Action`, `PERMISSIONS`, `is_allowed`, `can_view_all_files` | `auth`, `file_service`, GUI navigation | changing who may do what |
| `validation.py` (Bilgehan) | Allow-list input validation, vault path containment | `validate_username`, `password_problems`, `validate_file`, `Validator`, `safe_vault_path`, policy constants | `auth`, `file_service`, `storage` | changing password, filename, type or size rules |
| `crypto.py` (Dumith) | AES-256-GCM, key wrapping, AAD | `encrypt_bytes`, `decrypt_bytes`, `wrap_key`, `unwrap_key`, `build_aad`, `generate_key` | `file_service` | rarely; see section 10 |
| `integrity.py` (Dumith) | SHA-256, constant-time compare | `sha256_bytes`, `verify_sha256_*` | `file_service` | rarely |
| `file_service.py` (Dumith; audit policy by Bledar) | Upload / list / download / delete pipelines | `FileService`, error classes (`AuthError`, `PermissionDenied`, `ValidationError`, `IntegrityFailure`, `StorageError`, `AuditUnavailable`) | `auth`, `crypto`, `integrity`, `storage`, `database`, `audit` | changing the file workflow |
| `database.py` | SQLite schema and all SQL | `Database`, `_SCHEMA`, `_INSERT_*_SQL`, `_UPDATE_USER_SQL` | `auth`, `file_service`, `audit` | adding a column or query |
| `storage.py` | Ciphertext blobs in `vault/` | `Vault` | `validation.safe_vault_path` | changing how blobs are written |
| `audit.py` | HMAC-chained audit log, viewer, verification | `AuditLog` (`record_event`, `check_chain`, `view_audit_log`, `verify_chain`), `ChainStatus` | `database`, `auth` | changing audit format or checks |
| `gui/` | CustomTkinter interface (see `gui/__init__.py`) | `FileSecureGUI` (`app.py`), screens and pages | `app_context` | any visual change |
| `gui/theme.py` | Colours, fonts, labels | `BG`, `PRIMARY`, …, `font`, `ROLE_LABELS` | all GUI modules | changing look and feel |
| `gui/components.py` | Shared widgets and `Page` base class | `Banner`, `make_table`, `primary_button`, `Page.call` | all pages | adding a reusable widget |
| `gui/app.py` | Main window, sessions, threads, error display | `FileSecureGUI` (`show`, `run_async`, `_watchdog`, `handle_error`, `logout`) | screens, `shell` | changing session/error behaviour |
| `gui/auth_screens.py` | Setup, login, registration | `SetupScreen`, `LoginScreen`, `RegisterScreen` | `app` | changing those screens |
| `gui/shell.py` | Sidebar navigation after login | `MainShell` | pages | adding a page to the menu |
| `gui/dashboard.py`, `files.py`, `audit_viewer.py`, `user_management.py` | The pages | `DashboardPage`, `FilesPage`, `UploadPage`, `AuditPage`, `UsersPage` | `components`, `theme` | changing a page |
| `setup_demo.py` | Creates a demo environment | `main` | `app_context` | changing demo accounts or sample files |
| `tests/` | pytest suites (section 9) | | | adding tests |
| `tools/gui_walkthrough.py` | Drives the real GUI, captures screenshots | | `gui` | after changing screens |
| `tools/tamper_demo.py` | Corrupts a blob or audit row for demos | | `config`, `validation` | — |
| `FileSecure.spec`, `build.bat`, `run.bat` | Packaging and launching | | | changing the build |
| `assets/` | Icon files | | `config.resource_path` | — |
| `docs/` | Report, diagrams (`docs/diagrams/`), guides; `screenshots/` and `evidence/`, each split into `linux/` (final source) and `windows/` (pre-refactor build) | | | — |

## 2. Application start-up (`python main.py`)

1. `main.main()` parses `--data-dir`.
2. `config.ensure_paths()` creates `db/`, `vault/`, `keys/` and `logs/` under `%LOCALAPPDATA%\FileSecure` (or the given folder).
3. `main.configure_logging()` opens `logs/filesecure.log`.
4. `app_context.build_app()`:
   - `Database(paths.db_file)` opens SQLite, turns on foreign keys, creates tables (`_SCHEMA`);
   - `Vault(paths.vault_dir)`;
   - `AuditLog(db, audit.key, audit.head)`, which creates the HMAC key on first run (`audit.load_or_create_key`);
   - `AuthService(users=db, audit=audit, file_owner=…)`, then `audit.attach_auth(auth)`;
   - `FileService(auth=…, validator=Validator(), storage=vault, store=db, audit=audit)`.
5. `gui.FileSecureGUI(app)` builds the window (`gui/app.py`), styles tables, starts the result-queue poller and the session watchdog.
6. If `app.needs_admin_bootstrap()` is true (no admin exists), `SetupScreen` is shown; otherwise `LoginScreen`.

**How the GUI reaches the backend.** Screens and pages hold a reference to the `FileSecureGUI` window, which holds `app` (the `FileSecureApp` facade) and the current session `token`. A page calls `self.gui.app.<method>(self.token, ...)`:

- quick calls go through `Page.call`, which shows errors safely;
- slow calls go through `FileSecureGUI.run_async`, which runs them on a worker thread.

`FileSecureApp` forwards each call to `AuthService`, `FileService` or `AuditLog`, which check the token and the role. The GUI never imports `database`, `storage` or `crypto`.

## 3. Authentication flow (`auth.py`)

| Step | Where | What happens |
|---|---|---|
| Registration | `LoginScreen` → `RegisterScreen.submit` → `FileSecureApp.register` → `AuthService.register` → `_create_account` | `validate_username`, `password_problems`; duplicate check; Argon2id hash (`PasswordHasher`); random `kek_salt`; role is always `rbac.SELF_REGISTRATION_ROLE` (`user`); audit `register` |
| Password hashing | `AuthService.__init__` (`self._hasher`), `_verify_password` | Argon2id t=3, 64 MiB, p=4; salt embedded in the hash |
| Login | `LoginScreen.submit` (worker thread) → `AuthService.login` | Unknown user → dummy hash check + generic error; locked → `AccountLocked`; wrong password → counter++ and lock at `MAX_FAILED_ATTEMPTS`; success → reset counter, `_derive_kek`, new token |
| Session creation | end of `login` | `secrets.token_urlsafe(32)`; stored in `_sessions` keyed by SHA-256 of the token, with the KEK in memory |
| Session validation | `_get_session` (used by `validate_session` and `require_permission`) | Rejects unknown tokens; expires after `SESSION_IDLE_TIMEOUT` idle or `SESSION_ABSOLUTE_TIMEOUT` total; refreshes `last_seen` |
| GUI expiry | `FileSecureGUI._watchdog`, `handle_error` | After local inactivity longer than the timeout, asks the backend; any `AuthError` returns to login |
| Logout | `FileSecureGUI.logout` → `AuthService.logout` → `_end_session` | Removes the session and zeroes the KEK buffer (`_wipe`) |
| Lockout and unlock | `login`, `unlock_user` | 15 minutes (`LOCKOUT_SECONDS`); admins clear it in User Management |

## 4. File upload flow

`UploadPage.upload` (`gui/files.py`, worker thread) → `FileSecureApp.upload_file` → `FileService.upload_file` (`file_service.py`):

1. **Session + authorization:** `auth.require_permission(token, "upload")` returns `AuthContext` with the user id, role and KEK.
2. **File validation:** `_safe_filename`, then `validator.validate_file(name, size, type)` (`validation.validate_file`).
3. **SHA-256:** `integrity.sha256_bytes(data)` over the plaintext.
4. **Key generation:** `crypto.generate_key()` gives a new 256-bit DEK for this file only.
5. **AES-GCM encryption:** `crypto.build_aad(...)` binds file id, owner, name and storage id; `encrypt_bytes` uses a fresh random nonce.
6. **Key wrapping:** `crypto.wrap_key(dek, kek, aad)`.
7. **Ciphertext storage:** `Vault.save_ciphertext(storage_id, ...)` (`storage.py`): atomic write to `vault/blob_<hex>`.
8. **SQLite metadata:** `Database.create_file_record` (if this fails, the blob is deleted again).
9. **Audit:** `_audit_required` writes `upload/success`. If the audit log is unavailable, `_rollback_upload` removes metadata and blob and `AuditUnavailable` is raised.

## 5. File download flow (verify before release)

`FilesPage.download` → `FileSecureApp.download_file` → `FileService.download_file`:

1. `require_permission(token, "download", file_id)`. **Unauthorized access is rejected here** (wrong owner, wrong role, missing file all give the same `PermissionDenied`).
2. Load metadata (`Database.get_file_record`) and ciphertext (`Vault.read_ciphertext`).
3. `unwrap_key` with the session KEK. **Corrupted wrapped key or changed metadata (AAD) is rejected here.**
4. `decrypt_bytes`, which checks the GCM tag and AAD. **A modified ciphertext or tag is rejected here.**
5. `sha256_bytes(plaintext)` compared with the stored hash using `secrets.compare_digest`. **A substituted file or changed hash is rejected here.**
6. Destination checks, then `_audit_required(... "download")`. **No plaintext is written if the audit log is unavailable.**
7. Write to `dest.tmp`, then `os.replace`. On any failure the temp file is removed.

Steps 3–5 raise `IntegrityFailure`; the GUI shows the red security warning, and the file list shows **FAILED** (from the audit log, `Database.latest_file_verification`).

## 6. User roles

- **Defined in:** `rbac.PERMISSIONS` (role → action → `Scope.OWN` / `Scope.ANY`). File actions needing ownership are in `rbac.FILE_ACTIONS`.
- **Enforced in:** `AuthService.require_permission`, which every protected service method calls. The role is read from the database on each call.
- **Used by the GUI (display only):** `FileSecureApp.session_info` returns `can[action]` and `list_scope`. `MainShell` builds the menu from these values, and pages show or hide buttons.
- **Changing permissions safely:** edit `PERMISSIONS` only. Then update the expected values in `tests/test_rbac_supplemental.py` (`MATRIX`), the role tests in `tests/test_integration.py` (FT12–FT14, ST04–ST06, ST16), the table in `docs/auth_access_control.md` and the README. Remember the crypto limit: download of another user's file cannot work, because their DEKs are wrapped with *their* KEK.

## 7. Audit logging (`audit.py`)

- **Record:** `AuditLog.record_event` computes `mac = HMAC-SHA256(key, canonical(seq, ts, actor, action, outcome, file_id, details, prev_mac))` and inserts the row in one transaction (`Database.transaction`).
- **Key:** `keys/audit.key` (32 random bytes, created on first run, not in the database).
- **Head anchor:** `keys/audit.head` stores `seq:mac` of the newest row. It detects deleted rows at the end. New rows are numbered after the anchor, so the gap stays visible.
- **Verify:** `check_chain` checks contiguous numbering, links, every MAC and the anchor. `verify_chain(token)` is the authorized version used by the GUI, and it audits itself.
- **Which events must be recorded:** upload, download and delete successes (fail-closed; `FileService._audit_required`). Everything else is best effort, and write failures are logged (`FileService._audit`, `AuthService._audit`).
- **Limitations:** anyone who can read `audit.key` can forge a chain; anyone who can write both the DB and `audit.head` can truncate; a compromised OS defeats it. The log is tamper-*evident*, not tamper-proof.

## 8. Database and file storage

- **Location (Windows):** `%LOCALAPPDATA%\FileSecure\` containing `db\filesecure.db`, `vault\blob_*`, `keys\audit.key`, `keys\audit.head`, `logs\filesecure.log`.
- **Tables:** `users` (Argon2id hash, `kek_salt`, role CHECK, lockout fields), `files` (FK to users, wrapped DEK, nonces, SHA-256, `created_at`), `audit_log` (chain fields). See `database._SCHEMA` and the ER diagram (`docs/diagrams/05_database_schema.png`).
- **Why the vault holds ciphertext only:** anyone who copies the folder gets only encrypted blobs. The keys needed to open them are wrapped with password-derived KEKs that never touch the disk.
- **SQL safety:** every statement is constant text with `?` placeholders. Column names for updates come from `_UPDATE_USER_SQL`.

## 9. Common maintenance tasks

| Task | Edit |
|---|---|
| Change colours | `gui/theme.py` constants (`BG`, `PRIMARY`, `SUCCESS`, …) |
| Change typography | `gui/theme.FONT_FAMILY` and `font()`; table fonts in `FileSecureGUI._style_tables` |
| Add a GUI screen | New `Page` subclass in a `gui/` module. Register it in `MainShell.__init__` (`self.pages`), guarded by the role flag from `session_info`. Call the backend only through `self.gui.app` (+ `Page.call`) |
| Change allowed file types | `validation.ALLOWED_FILE_TYPES`; update `tests/test_validation_supplemental.py` and the user guide |
| Change maximum upload size | `validation.MAX_FILE_SIZE` (the GUI reads it through `FileSecureApp.policy`) |
| Change session timeout | `auth.SESSION_IDLE_TIMEOUT`, `auth.SESSION_ABSOLUTE_TIMEOUT` (the GUI watchdog uses the same constant) |
| Change lockout policy | `auth.MAX_FAILED_ATTEMPTS`, `auth.LOCKOUT_SECONDS` |
| Change password policy | `validation.PASSWORD_MIN_LEN`, `PASSWORD_MAX_LEN`, `PASSWORD_MIN_CLASSES`, `COMMON_PASSWORDS` |
| Update dependencies | Edit pins in `requirements.txt` / `requirements-dev.txt`, `pip install -r requirements-dev.txt`, run tests, `pip-audit -r` on both files |
| Add a test | New `tests/test_*.py`; use `build_app(tmp_path, password_params=FAST, kek_params=FAST)` for integration or `tests/supplemental_fakes.make_auth()` for auth unit tests. Never use the real data folder |
| Run all tests | `python -m pytest tests -v` |
| Run security scans | `bandit -r gui main.py app_context.py config.py database.py storage.py audit.py setup_demo.py auth.py crypto.py file_service.py integrity.py rbac.py validation.py` and `pip-audit -r requirements.txt` |
| Build the Windows executable | `build.bat` → `dist\FileSecure\FileSecure.exe`, `dist\FileSecure_Windows.zip` |
| Find diagnostic logs | `%LOCALAPPDATA%\FileSecure\logs\filesecure.log` |
| Isolated demo environment | `python setup_demo.py --data-dir demo_data`, then `python main.py --data-dir demo_data` |
| Start-up errors | Read the log; check Python ≥ 3.11 and `pip install -r requirements.txt`; try a fresh `--data-dir` to rule out a damaged database; `run.bat` recreates a broken `.venv` |

## 10. Security change warnings

Do not change these casually. Each has tests that must still pass.

| Area | Why it matters | Where | Tests to run |
|---|---|---|---|
| Nonce handling | Reusing a nonce with the same key in GCM breaks confidentiality and integrity | `crypto.generate_nonce`, `encrypt_bytes`, `wrap_key` | `test_crypto.py`, `test_file_service.py::test_unique_keys_and_nonces_per_upload` |
| Key derivation | Changing Argon2 parameters or `kek_salt` use makes every existing file undecryptable | `auth._derive_kek`, `KdfParams` | FT16/FT17, `test_kek_is_deterministic_per_user_and_never_stored` |
| Key wrapping / AAD | The AAD layout must match between upload and download, or every file fails | `crypto.build_aad`, `wrap_key`, `unwrap_key` | `test_crypto.py`, ST12, ST13 |
| Integrity verification | Plaintext must never be written before GCM and SHA-256 pass | `FileService.download_file` | ST10–ST13 |
| Authorization checks | Every protected service method must call `require_permission` first; GUI hiding is not enough | `auth.require_permission`, `FileService`, `AuditLog._require_view`, `FileSecureApp.list_users` | `test_rbac_supplemental.py`, ST04–ST06, ST16, ST18 |
| Audit chain | Changing `_canonical` or the MAC input invalidates existing logs | `audit._canonical`, `record_event`, `check_chain` | ST17, ST17b |
| Persistent keys | Deleting or regenerating `keys/audit.key` makes old records unverifiable | `audit.load_or_create_key` | ST17 |
| Transactions | Partial writes leave records without blobs or the reverse | `Database._execute`, `transaction`, upload rollback | `test_audit_failure_handling.py` |

After any change: `python -m pytest tests -v`, Bandit, and `python tools/gui_walkthrough.py docs/screenshots/windows`.

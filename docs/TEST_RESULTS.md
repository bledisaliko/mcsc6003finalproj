# FileSecure — Test Results

Two environments produced results on **2026-12-12**:

- **Windows (Bledar's PC):** run by Bledar on the build *before* the final code-quality changes.
- **Linux test environment:** used by the AI assistant, which cannot run Windows commands. It ran the *final* source.

The Windows checks **must be repeated on the final source** (commands in section 6). Raw output is in `docs/evidence/linux/` (final source) and `docs/evidence/windows/` (pre-refactor build); screenshots are in `docs/screenshots/linux/` and `docs/screenshots/windows/`.

## 1. Summary

| Check | Windows 11, Python 3.14.11 (pre-refactor build, reported by Bledar) | Linux, Python 3.12.3 (final source) |
|---|---|---|
| Automated tests | 76 passed, 0 failed, 1 skipped (14.29 s); build-time run 76 passed, 1 skipped | **275 passed, 0 failed, 1 skipped** (6.2 s) |
| GUI walkthrough (`tools/gui_walkthrough.py`) | 24/24 passed (`docs/evidence/windows/gui_walkthrough_results_pre_refactor_build.txt`) | **24/24 passed** (`docs/evidence/linux/gui_walkthrough_results.txt`) |
| Bandit | 2,873 LOC: 0 high, 0 medium, 3 low | **3,784 LOC (incl. `gui/` package): 0 high, 0 medium, 1 low** (false positive, section 4) |
| pip-audit `requirements.txt` | No known vulnerabilities | No known vulnerabilities |
| pip-audit `requirements-dev.txt` | not reported | No known vulnerabilities |
| PyInstaller build | 6.22.3, `FileSecure.exe` built and launched | Linux bundle of the final source built and launched (packaging check only, not a Windows build) |
| Packaged app, manual checks | Admin setup and login, three roles created, registration, upload, download (PDF opened), AES-GCM + SHA-256 success, restart then download again | **Not possible on Linux** |

## 2. Automated tests by origin (final source)

| File | Origin | Test functions | Test cases | Result |
|---|---|---|---|---|
| `tests/test_crypto.py` | Dumith (original) | 12 | 12 | 12 passed |
| `tests/test_integrity.py` | Dumith (original) | 6 | 6 | 6 passed |
| `tests/test_file_service.py` | Dumith (original) | 13 | 13 | 13 passed |
| `tests/test_integration.py` | Bledar (integration phase) | 37 | 46 | 45 passed, 1 skipped |
| `tests/test_auth_supplemental.py` | New supplemental (final phase) | 25 | 43 | 43 passed |
| `tests/test_rbac_supplemental.py` | New supplemental (final phase) | 10 | 48 | 48 passed |
| `tests/test_validation_supplemental.py` | New supplemental (final phase) | 20 | 99 | 99 passed |
| `tests/test_audit_failure_handling.py` | New (final phase) | 9 | 9 | 9 passed |
| **Total** | | **132** | **276** | **275 passed, 1 skipped, 0 failed** |

"Test cases" counts each parametrized input separately. **Bilgehan's original tests** (`tests/test_auth.py`, `test_rbac.py`, `test_validation.py`, `auth_fakes.py`; 151 tests per `auth_access_control.md`) are **not in the project folder and were not recreated**. The supplemental files were written independently against the real interfaces and documented behaviour, and have distinct names. The skipped case is the `a\x00b.txt` parameter of ST07: a NUL byte cannot exist in a real filename, and the same input is covered directly by `test_ST07b` and `test_invalid_filenames`.

### Supplemental coverage

- **Authentication** (`test_auth_supplemental.py`): valid and invalid registration, duplicate and case-insensitive usernames, reserved names, password policy (length, classes, common, contains username, control characters, maximum length), Argon2id hashing, unique salts, login success, identical errors for wrong password, unknown and malformed users, failed-attempt counting and reset, lockout and its expiry, unknown-user lockout, admin unlock, deterministic per-user KEK never stored, idle timeout with activity refresh, absolute timeout, logout and token reuse, invalid tokens, role change applying to existing sessions, one-time admin bootstrap, privileged account creation restrictions, no secrets in audit details, safe error messages.
- **RBAC** (`test_rbac_supplemental.py`): every role × action pair of the documented matrix (own file, another user's file, no file), default deny for unknown roles and actions, missing user or owner, `share` denied for all roles, matrix table consistency, service-level checks through `require_permission` (ownership, admin delete-any, admin and auditor download denied, identical denial for missing and foreign files, identity taken from the session, not the caller).
- **Validation** (`test_validation_supplemental.py`): valid and invalid usernames (including Cyrillic look-alike and SQL payloads), password length boundaries (11/12 and 128/129), filenames (traversal, separators, NUL, Windows device names, hidden, trailing dot/space, 256 characters, shell and markup characters, right-to-left override), every allowed type and common disallowed ones, size boundaries (0, 1, 25 MiB, 25 MiB + 1, non-integers), extension/declared-type mismatch, storage-id format, vault containment including symlink escape.
- **Audit and cleanup failures** (`test_audit_failure_handling.py`): upload rolled back when its success cannot be audited; download not released; delete restored; a failed failure-record does not mask the original error; metadata failure removes the blob; metadata **and** cleanup failure keeps the original error and records the orphan id; ciphertext cleanup failure on delete is recorded; logs contain no password, token or file content; clear GUI message.

## Functional tests

| Test ID | Objective | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|
| FT01 | Register a valid standard user | Account created with role `user`, Argon2id hash stored | Role `user`; hash starts `$argon2id$` | PASS | `test_FT01_register_valid_standard_user`; screenshot 05 |
| FT02 | Reject duplicate registration | `ValidationError`, also for different case | Rejected for `alice` and `ALICE` | PASS | `test_FT02_duplicate_registration_rejected` |
| FT03 | Successful login | Session token; session info shows user and role | Token issued; `login/success` audited | PASS | `test_FT03_successful_login`; screenshot 06 |
| FT04 | Reject incorrect credentials | Same generic error for wrong password and unknown user | Identical messages | PASS | `test_FT04_incorrect_credentials_rejected`; screenshot 03 |
| FT05 | Logout | Session invalid afterwards | Session rejected; `logout/success` audited | PASS | `test_FT05_logout` |
| FT06 | Authorized upload | File stored, metadata returned | Upload succeeded and audited | PASS | `test_FT06_FT07_...`; screenshot 08 |
| FT07 | Stored contents are encrypted | Vault blob ≠ plaintext; size = plaintext + 16-byte tag; no plaintext in DB or vault | Confirmed | PASS | `test_FT06_FT07_...`; screenshot 11 |
| FT08 | Authorized download | File written after verification | Written; listing shows "Verified" | PASS | `test_FT08_FT09_...`; screenshot 10 |
| FT09 | Downloaded = original | Byte-identical | Identical | PASS | `test_FT08_FT09_...`; GUI check "download content matches original" |
| FT10 | Authorized deletion | Metadata and vault blob removed | Both removed | PASS | `test_FT10_delete` |
| FT11 | Correct file listing | User: own files; Admin and Auditor: all; no key material in results | As expected | PASS | `test_FT11_listing_is_permission_filtered`; screenshot 19 |
| FT12 | Administrator role | Upload/download own, delete any, view audit, manage users and roles | All succeeded | PASS | `test_FT12_admin_role`; screenshots 13, 15 |
| FT13 | Standard User role | Upload/download/delete own; no audit or user management | As expected | PASS | `test_FT13_standard_user_role`; screenshot 06 |
| FT14 | Read-Only/Auditor role | List and audit only; upload/download/delete/manage denied | As expected | PASS | `test_FT14_auditor_role_is_read_only`; screenshots 18, 19 |
| FT15 | Audit records generated | register, bootstrap_admin, create_user, login, upload, download, delete recorded; no passwords or tokens | Confirmed | PASS | `test_FT15_audit_records_generated`; screenshot 16 |
| FT16 | Restart keeps records | Users and file list survive a new process | Confirmed | PASS | `test_FT16_FT17_...`; GUI check "restart" |
| FT17 | Files decrypt after restart | Same password re-derives the KEK; download succeeds | Byte-identical after restart | PASS | `test_FT16_FT17_...` |

## Security tests

| Test ID | Objective | Expected Result | Actual Result | Status | Evidence |
|---|---|---|---|---|---|
| ST01 | Lockout after repeated failures | 5 failures lock for 15 min, even the correct password is refused; admin can unlock | As expected; `lockout` audited | PASS | `test_ST01_...`; screenshot 23 |
| ST02 | Invalid sessions rejected | Empty, forged, altered tokens → `AuthError` | Rejected | PASS | `test_ST02_invalid_sessions_rejected` |
| ST03 | Expired sessions rejected | After 15 min idle → `SessionExpired`, then invalid | As expected; `session_expired` audited | PASS | `test_ST03_...`; screenshot 22 |
| ST04 | Unauthorized file access denied | Bob cannot download Alice's file; nothing written | Denied | PASS | `test_ST04_ST05_...`; screenshot 14 (admin) |
| ST05 | Unauthorized deletion denied | Bob cannot delete Alice's file | Denied; record intact | PASS | `test_ST04_ST05_...` |
| ST06 | Role escalation denied | User cannot set roles or create admins; admin cannot change own role; second bootstrap refused | All denied | PASS | `test_ST06_role_escalation_denied` |
| ST07 | Malicious file names rejected | `..secret.txt`, `CON.txt`, `.hidden.txt`, `bad;rm -rf.txt`, `report.pdf.exe` rejected, vault untouched | Rejected (NUL case: see ST07b) | PASS | `test_ST07_*`, `test_ST07b_*` |
| ST08 | Path traversal rejected | `../../etc/passwd`, `..\..\x`, absolute paths rejected by the vault | Rejected | PASS | `test_ST08_*` |
| ST09 | SQL injection inputs handled | Payloads in login, registration and file id do nothing; tables intact | As expected | PASS | `test_ST09_sql_injection_inputs_handled` |
| ST10 | Modified ciphertext detected | `IntegrityFailure`; no output file; audited; listing shows FAILED | As expected | PASS | `test_ST10_...`; screenshot 12 |
| ST11 | Corrupted GCM tag detected | `IntegrityFailure` | As expected | PASS | `test_ST11_corrupted_gcm_tag_detected` |
| ST12 | File substitution detected | Swapping another file's ciphertext fails (AAD binding) | Detected | PASS | `test_ST12_file_substitution_detected` |
| ST13 | Metadata tampering detected | Renaming in DB (AAD) and replacing stored SHA-256 both fail | Detected | PASS | `test_ST13_metadata_tampering_detected` |
| ST14 | Disallowed types rejected | `.exe`, `.ps1`, `.js`, no extension rejected | Rejected | PASS | `test_ST14_*` |
| ST15 | Oversized files rejected | > 25 MiB and empty files rejected | Rejected | PASS | `test_ST15_*` |
| ST16 | Audit logs restricted | User denied view and verify; dashboard feed shows only own events; MACs never returned | As expected | PASS | `test_ST16_*`; screenshot 06 vs 13 |
| ST17 | Audit modification detected | Edited rows, deleted rows and tail truncation detected; gap stays visible after later writes | Detected | PASS | `test_ST17_*`, `test_ST17b_*`; screenshot 20 |
| ST18 | Direct service calls rejected | Calls that bypass the GUI hit the same RBAC checks | Denied | PASS | `test_ST18_direct_service_calls_rejected` |
| ST19 | Logged-out session not reusable | All operations rejected after logout | Rejected | PASS | `test_ST19_*` |
| ST20 | No self-assigned privileged roles | `register` has no role parameter; reserved names blocked | As expected | PASS | `test_ST20_*`; screenshot 04/05 |

Additional storage-layer tests: `test_db_constraints_and_parameterized_update` (column allow-list, CHECK constraint, foreign key present) and `test_no_secrets_on_disk` — both PASS.

## 3. GUI verification

`tools/gui_walkthrough.py` drives the real GUI and backend in a temporary data folder; only file dialogs and confirmation boxes are answered programmatically. After the GUI was split into the `gui/` package it passed 24/24 on Linux. The new screenshots match the pre-refactor ones except for run-specific data such as times and IDs (pixel comparison, 0–0.5 % differing pixels, from timestamps). Checks: first-run setup, login, invalid login, registration with policy feedback, role-specific navigation for all three roles, empty state, upload, download with content comparison, ciphertext on disk, tamper detection with dialog, admin denied on another user's file, account creation, audit view, filter and verification, audit tampering detection, minimum window size, session expiry back to login, lockout message, and decryption after restart.

## 4. Static analysis (Bandit)

Command: `bandit -r gui main.py app_context.py config.py database.py storage.py audit.py setup_demo.py auth.py crypto.py file_service.py integrity.py rbac.py validation.py`. Raw output: `docs/evidence/linux/bandit_output.txt`. No `# nosec` suppressions.

| Finding | Status | Explanation |
|---|---|---|
| B105 hard-coded password string, `database.py` `_UPDATE_USER_SQL` | **Open, false positive** | The dictionary key `"password_hash"` is a column name mapped to the constant statement `UPDATE users SET password_hash = ? WHERE user_id = ?`. The value is supplied as a parameter (an Argon2id hash produced by `AuthService`). No credential is in the source. The statement is kept as it is, because rewriting secure SQL only to silence a scanner would reduce clarity. An explanatory comment is next to it. |
| B110 try/except/pass, `file_service._audit` | **Fixed** | Audit-write failures are now logged (action, outcome, exception type only). Successful upload, download and delete are fail-closed: see `file_service` module docstring. |
| B110 try/except/pass, upload cleanup in `file_service` | **Fixed** | The cleanup failure is logged with the storage id, an audit record `upload/cleanup_failure` with `orphan=<id>` is attempted, and the original `StorageError` is raised. |
| Earlier: 5× B608, 2× B110 in new code | Fixed in the integration phase | Constant SQL; logged GUI logout failures |

## 5. Dependency scanning

`pip-audit -r requirements.txt` and `pip-audit -r requirements-dev.txt`: **No known vulnerabilities found** (`docs/evidence/linux/pip_audit_output.txt`). `cryptography` was upgraded from 44.0.2 to 51.0.1 in the integration phase.

## 6. Windows verification of the final source

**Reported run (12 December 2026, Bledar's Windows 11 PC):**

- `tools\gui_walkthrough.py` on the final source: **24/24 checks passed** (`docs/evidence/windows/gui_walkthrough_results_final_source.txt`); screenshots in `docs/screenshots/windows/` regenerated. `10_download_verified.png` was redacted (download path contained the Windows username).
- `build.bat` completed and rebuilt `dist\FileSecure` and `..\FileSecure_Final\03_FileSecure_Windows.zip`. `build.bat` runs `pytest -q` first and stops on any failure, so the suite passed on Windows; **the exact counts were not recorded**.
- **Not yet recorded for the final source on Windows:** pytest counts, Bandit, pip-audit, and the packaged-executable checklist below.

### Commands (for completing the remaining Windows records)

The final changes (GUI package split, audit failure policy, new tests) were tested on Linux only. On Windows, in the project folder:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest tests -v                       # expect 275 passed, 1 skipped (Windows may also skip the symlink test)
.\.venv\Scripts\python.exe tools\gui_walkthrough.py docs\screenshots\windows
.\.venv\Scripts\bandit.exe -r gui main.py app_context.py config.py database.py storage.py audit.py setup_demo.py auth.py crypto.py file_service.py integrity.py rbac.py validation.py
.\build.bat
```

The walkthrough's `10_download_verified.png` shows the full download path, which includes the Windows username: redact it before publishing (done for the copy in this repository).

### Packaged executable checklist (after `build.bat`)

Use a fresh data folder: close the app and rename `%LOCALAPPDATA%\FileSecure` if it exists.

- [ ] `FileSecure.exe` starts by double-click from a copy of the `FileSecure` folder outside the project
- [ ] First-run setup creates the administrator; a Standard User can register
- [ ] Login, wrong-password message, logout
- [ ] Upload a .txt and a .pdf; download both; contents identical
- [ ] Delete a file (confirmation shown)
- [ ] Admin: All Files, Audit Logs, User Management (create an auditor)
- [ ] Auditor: no Upload/Download/Delete buttons; audit chain verifies
- [ ] Close and reopen: accounts and files still there; an earlier file downloads correctly
- [ ] Tamper check: close the app, run `python tools\tamper_demo.py --data-dir "%LOCALAPPDATA%\FileSecure" --file <name>`, reopen; the download is blocked with the red warning

## 7. Known limitations

See `docs/KNOWN_LIMITATIONS.md`.

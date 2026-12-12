# FileSecure — Authentication, Access Control & Input Validation (S2)

Modules: `auth.py`, `rbac.py`, `validation.py`
Tests: `tests/test_auth.py`, `tests/test_rbac.py`, `tests/test_validation.py` (test doubles in `tests/auth_fakes.py`)

All policy values below are **proposed defaults for team agreement** (TEAM_TASKS section 6). Each lives in one constant at the top of its module.

## 1. Service interface

| Function | Purpose | Errors |
|---|---|---|
| `AuthService.register(username, password)` | Create a **Standard User**. No role parameter exists. | `ValidationError` |
| `AuthService.login(username, password)` | Authenticate, derive KEK, return session token | `AuthError`, `AccountLocked` |
| `AuthService.logout(session_token)` | Invalidate session, wipe KEK buffer | returns `False` if not active |
| `AuthService.validate_session(session_token)` | Non-secret info for the GUI (`user_id`, `username`, `role`) | `AuthError`, `SessionExpired` |
| `AuthService.require_permission(session_token, action, file_id=None)` | Validate session + RBAC + ownership; returns `AuthContext(user_id, username, role, kek)` | `AuthError`, `SessionExpired`, `PermissionDenied` |
| `AuthService.bootstrap_admin(username, password)` | First-run creation of the first Admin; refused once any Admin exists | `PermissionDenied` |
| `AuthService.create_user / set_role / unlock_user(admin_token, ...)` | Admin-only account management | `PermissionDenied`, `ValidationError` |
| `validation.validate_file(filename, size, file_type)` / `Validator()` | Upload validation (adapter plugs into `FileService(validator=...)`) | `ValidationError` |
| `validation.safe_vault_path(vault_dir, storage_id)` | Vault path that cannot escape the vault directory (for S1) | `ValidationError` |
| `auth.safe_error_message(exc)` | Map any exception to a GUI-safe message | — |

Error types are the shared ones already defined in `file_service.py` (`AuthError`, `PermissionDenied`, `ValidationError`), so `FileService` handles S2's errors without wrapping them. `AccountLocked` and `SessionExpired` subclass `AuthError`.

`AuthService(users=..., audit=..., file_owner=owner_lookup_from_store(file_store))` wires in S1's user store, audit service and file metadata store.

## 2. Authentication and password security

- **Hashing:** Argon2id via `argon2-cffi` `PasswordHasher` (t=3, m=64 MiB, p=4; RFC 9106 second recommendation). Each hash embeds its own random 16-byte salt. Hashes are upgraded transparently on login if parameters change (`check_needs_rehash`).
- **Password policy:** 12–128 characters; at least 3 of lowercase/uppercase/digit/symbol; no control characters; not on a common-password list; must not contain the username. All violations are reported together.
- **Username policy:** 3–32 ASCII characters `[a-z][a-z0-9._-]*`, case-insensitive (stored lower-case, so `Alice` and `alice` cannot coexist), reserved names (`admin`, `root`, `auditor`, …) blocked for self-registration. ASCII-only prevents homoglyph impersonation.
- **No enumeration:** wrong password, unknown username and malformed username return the same message, and unknown usernames still run an Argon2 verification against a dummy hash so timing is similar.
- **Lockout:** 5 consecutive failures lock the account for 15 minutes; during the lock even the correct password is refused. Unknown usernames are tracked the same way so lockout itself does not reveal whether an account exists. An Admin can `unlock_user`.

## 3. Sessions

- Token: `secrets.token_urlsafe(32)` (256 bits), unique per login. Sessions live in process memory only, indexed by SHA-256 of the token.
- **Idle timeout** 15 minutes (refreshed by each successful check); **absolute timeout** 8 hours.
- Logout removes the session and zeroes the KEK buffer; a replayed token after logout or expiry is rejected.
- The role is **re-read from the user store on every `require_permission` call**, so role changes and account deletion apply to existing sessions immediately.

## 4. Key-encryption key (coordination with S3)

At login the KEK is derived as `Argon2id(password, kek_salt, 32 bytes)` with a per-user 16-byte `kek_salt` separate from the password-hash salt. It is held only in the session and returned in `AuthContext.kek` to `FileService`, matching the default design in `architecture.md`. It is never written to the user store, logs or source. Consequence: a **password reset makes the user's existing files unrecoverable** unless DEKs are re-wrapped, so password change/reset is not implemented yet (team decision).

## 5. Role-permission matrix (`rbac.PERMISSIONS`)

| Action | Admin | Standard User | Read-Only/Auditor |
|---|---|---|---|
| upload | own | own | deny |
| list | all files | own files | all files (metadata only) |
| download | own files | own files | deny |
| delete | any file | own files | deny |
| view_audit | yes | deny | yes |
| manage_users | yes | deny | deny |
| share (optional) | deny | deny | deny |

Rules: unknown role or action → deny; file-scoped actions (download/delete/share) with an unknown or missing file → deny with the same message as "not yours" (no existence oracle). Admin download of other users' files is denied because, under the owner-KEK design, it could not be decrypted anyway; if the team adopts the master-key variant in `architecture.md`, change one line in the matrix.

Privilege escalation controls: `register()` has no role argument and always creates `user`; the first Admin is created only through `bootstrap_admin` (first-run, refused once an Admin exists); further privileged accounts and role changes need `manage_users`; Admins cannot change their own role.

## 6. File input validation

- **Filename:** NFC-normalized; ≤255 chars; allow-list `[A-Za-z0-9][A-Za-z0-9 ._()-]*`; rejects `/`, `\`, `..`, NUL/control chars, hidden files, Windows device names (`CON`, `LPT1`, …), trailing dot/space. Error messages never echo the input.
- **Type:** allow-list `txt md csv pdf png jpg jpeg gif docx xlsx pptx odt ods`; the declared type must equal the final extension (blocks `invoice.pdf.exe`). Files without an extension are rejected.
- **Size:** 1 byte to 25 MiB.
- **Vault paths:** the vault never uses user filenames. `safe_vault_path` accepts only service-generated ids (`blob_<32 hex>`) and verifies the resolved path stays inside the vault.

## 7. Audit events produced by S2

`register` (success/failure), `login` (success/failure/locked), `lockout`, `logout`, `session_expired`, `<action>` with outcome `denied` for every authorization denial, `bootstrap_admin`, `create_user`, `set_role`, `unlock_user`. Passwords, tokens and keys are never logged; invalid usernames are not echoed into the log.

## 8. Threat-and-mitigation table (S2 rows complete; S1/S3 rows to confirm)

| # | Threat | Mitigation | Verified by |
|---|---|---|---|
| T1 | Online password guessing / brute force | Lockout after 5 failures for 15 min; Argon2id cost | `test_lockout_after_repeated_failures`, `test_successful_login_resets_failure_counter` |
| T2 | Username enumeration | Identical errors, dummy-hash timing, lockout for unknown users | `test_wrong_password_and_unknown_user_give_same_error`, `test_unknown_usernames_lock_out_too` |
| T3 | Offline cracking of a stolen user DB | Salted Argon2id hashes, strong password policy, no plaintext | `test_password_stored_as_salted_argon2id_hash`, `test_weak_passwords_rejected` |
| T4 | Session hijack / replay of old token | 256-bit random tokens, idle + absolute expiry, invalidation on logout | `test_logout_invalidates_session_and_replay_fails`, `test_idle_timeout_expires_session`, `test_absolute_timeout_expires_active_session`, `test_forged_or_missing_tokens_rejected` |
| T5 | Horizontal privilege escalation (another user's file) | Ownership check in `require_permission`, deny-by-default | `test_cross_user_download_and_delete_denied`, `test_permission_matrix` |
| T6 | Vertical privilege escalation (self-register or self-promote to Admin) | No role in `register`, reserved names, `manage_users` required, no self role change | `test_register_signature_has_no_role_parameter`, `test_standard_user_cannot_escalate`, `test_admin_cannot_change_own_role`, `test_bootstrap_admin_only_once` |
| T7 | Bypassing the GUI with direct backend calls | All checks in service layer; role read from DB, not from caller | `test_auditor_is_read_only`, `test_logged_out_and_expired_sessions_blocked_at_file_service`, `test_admin_creates_auditor_and_role_change_applies_immediately` |
| T8 | Path traversal / malicious filenames | Filename allow-list, generated storage ids, `safe_vault_path` | `test_malicious_filenames_rejected`, `test_safe_vault_path_rejects_bad_ids` |
| T9 | Malicious or oversized uploads | Type allow-list, extension match, size bounds | `test_disallowed_types_rejected`, `test_declared_type_must_match_extension`, `test_invalid_sizes_rejected`, `test_malicious_upload_rejected_by_validator` |
| T10 | Information leakage through errors | Safe, generic messages; inputs not echoed | `test_safe_error_message_hides_internals`, `test_error_messages_do_not_echo_input` |
| T11 | SQL injection via username | Strict username allow-list (S2) + parameterized queries (S1) | `test_malformed_usernames_rejected`; S1 DB tests to add |
| T12 | File/ciphertext tampering or substitution | AES-256-GCM tag + AAD + SHA-256 (S3) | `test_tampered_ciphertext_blocks_download`, `test_swapped_ciphertext_between_files_detected`, `test_altered_metadata_detected_via_aad` |
| T13 | Key disclosure at rest | Envelope encryption; KEK only in memory (S2/S3) | `test_kek_never_persisted`, `test_unique_keys_and_nonces_per_upload` |
| T14 | Audit log tampering | HMAC-linked audit records (S1) | S1 to add |

## 9. Limitations

- Sessions are in-memory: restarting the app logs everyone out (intended for a single-host desktop app).
- KEK zeroing is best effort; Python may keep other copies in memory. A compromised host is out of scope.
- Lockout enables a local denial of service against a known username; Admin unlock mitigates it.
- No password change/reset yet because of the credential-derived KEK (section 4).

## 10. Integration notes

- **S3 (`file_service.list_files`):** it always calls `list_file_records(user_id=ctx.user_id)`, so Admin and Auditor only see their own files. To match the matrix, pass `user_id=None` when `rbac.can_view_all_files(ctx.role)` is true.
- **S1 (`database.py`):** implement the `auth.UserStore` protocol: `create_user`, `get_user`, `get_user_by_username`, `update_user`, `count_users(role=None)`. Columns: `user_id TEXT PK`, `username TEXT UNIQUE` (store the canonical lower-case value), `password_hash TEXT`, `kek_salt BLOB`, `role TEXT CHECK(role IN ('admin','user','auditor'))`, `failed_attempts INTEGER`, `locked_until REAL NULL`, `created_at REAL`. Use parameterized queries only.
- **S1 (`audit.py`):** `record_event(actor_id, action, outcome, file_id=None, details=None)`, same signature `file_service` uses. `view_audit_log(session_token)` should call `auth.require_permission(token, "view_audit")`.
- **S1 (`main.py`):** on first run with no Admin, call `bootstrap_admin`; never expose it on the registration screen. Use `validate_session()` to decide which controls to show and `safe_error_message()` for dialogs.

## 11. Test evidence

`pytest`: 182 passed (151 S2 tests + 31 existing S3 tests). Bandit on `auth.py`, `rbac.py`, `validation.py`: no issues. `pip-audit -r requirements.txt` reports advisories for the pinned `cryptography==44.0.2` (fixed in 48.0.1–50.0.0) and `pytest==8.3.5` (fixed in 9.0.3); `argon2-cffi==23.1.0` has none. Bumping the shared pins is a team decision.

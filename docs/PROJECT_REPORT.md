---
title: "FileSecure — Final Project Report"
---

<div class="cover">
<img class="cover-logo" src="../assets/filesecure.png" alt="FileSecure shield logo">
<h1 class="cover-title">FileSecure</h1>
<p class="cover-subtitle">A GUI-Based Secure File Storage System with Encryption, Access Control, and Integrity Verification</p>
<p class="cover-meta">Final Project Report · Version 1.0.0</p>
<p class="cover-meta">MCSC 6003 · Humber Polytechnic · December 2026</p>
<table class="cover-team">
<tr><th>Team member</th><th>Responsibility</th></tr>
<tr><td>Bilgehan Tugcu</td><td>Authentication, sessions, RBAC, input validation</td></tr>
<tr><td>Dumith Chequer Do Couto Bou Habib</td><td>Encryption, key management, integrity, secure file service</td></tr>
<tr><td>Bledar Saliko</td><td>GUI, storage, audit logging, integration, testing, packaging</td></tr>
</table>
</div>

<div class="toc-page">

**Contents**

1. Introduction · 2. Problem statement · 3. Objectives · 4. Scope · 5. Technology stack · 6. Layered architecture · 7. Authentication and password security · 8. Role-based access control · 9. AES-256-GCM and envelope encryption · 10. SHA-256 integrity verification · 11. SQLite and encrypted storage · 12. Tamper-evident audit logging · 13. Input validation · 14. Secure coding practices · 15. Source code organization and maintainability · 16. Threat model · 17. Functional and security testing · 18. Windows testing results · 19. Static analysis and dependency scanning · 20. Application screenshots · 21. Team responsibilities and contributions · 22. Known limitations · 23. Lessons learned · 24. Conclusion · 25. References

</div>

## 1. Introduction

FileSecure is a Windows desktop application for storing files in a local encrypted vault. Users sign in, upload files that are encrypted before they reach the disk, and retrieve them only after their integrity has been verified. Each action is checked against the user's role, and security events are written to a tamper-evident audit log. The application implements the design in the team's proposal of 17 November 2026 using vetted libraries only: `cryptography` (AES-256-GCM), `argon2-cffi` (Argon2id), Python's `hashlib`/`hmac` (SHA-256, HMAC-SHA256), SQLite and CustomTkinter.

## 2. Problem statement

Sensitive documents kept as plaintext on laptops and shared drives are exposed to theft, insider misuse, malware and lost devices, and silent modification of a file often goes unnoticed until it causes damage. The problem touches all three pillars of the CIA triad: who can read a file, whether it has been altered, and whether its owner can still retrieve it. FileSecure demonstrates how layered, well-understood controls address these risks in a usable desktop application.

## 3. Objectives

1. Protect stored files from disclosure using authenticated encryption.
2. Enforce least-privilege access through authentication and role-based access control.
3. Detect unauthorized modification using SHA-256 and GCM authentication tags.
4. Record security events in a tamper-evident audit log.
5. Apply secure architecture and coding practices, and verify them with tests and scans.

## 4. Scope

**Implemented:** registration, login and logout; three roles (Administrator, Standard User, Read-Only/Auditor); encrypted upload; verified download; permission-filtered listing; deletion; integrity verification on every retrieval with a visible warning; audit logging with an authorized viewer and chain verification; input validation; first-run administrator setup; user management; Windows packaging.

**Not implemented:** optional file sharing (the RBAC `share` action is granted to no role) and password change or reset (section 22).

**Out of scope (proposal §4.3):** network or cloud deployment, hardware or enterprise key management, and defence against a fully compromised host.

## 5. Technology stack

| Area | Choice |
|---|---|
| Language | Python 3.11+ (tested on 3.12.3 on Linux and 3.14.11 on Windows 11) |
| GUI | CustomTkinter 5.2.2 on Tkinter/ttk |
| Cryptography | `cryptography` 51.0.1 (AESGCM); `hashlib`, `hmac`, `secrets` |
| Password hashing / KDF | `argon2-cffi` 23.1.0 (Argon2id) |
| Storage | SQLite through `sqlite3`; vault folder for ciphertext |
| Testing and analysis | pytest 9.2.0, Bandit 1.9.4, pip-audit 2.10.1 |
| Packaging | PyInstaller 6.22.3 (one-folder Windows build) |

## 6. Layered system architecture

FileSecure keeps the four layers of the proposal. The presentation layer collects input and displays authorized results; it makes no security decisions. The application/service layer validates sessions, enforces RBAC, validates input and coordinates file operations. The cryptographic layer performs encryption, key wrapping and hashing with vetted libraries. The storage layer persists users, metadata, wrapped keys, ciphertext and audit records.

![Figure 1 — System architecture and module ownership](diagrams/01_system_architecture.png){.wide}

Every module receives its dependencies by injection. Bilgehan's `AuthService` and Dumith's `FileService` were written against protocols (`UserStore`, `FileRecordStore`, `StorageService`, `AuditService`), and the storage layer implements those protocols exactly. `app_context.build_app` wires the real components together, and the tests wire the same components into temporary folders.

![Figure 2 — Trust boundaries](diagrams/04_trust_boundaries.png){.medium}

Nothing arriving from the GUI is trusted for identity or role: every request carries the session token and is re-checked. No plaintext, unwrapped key, password or token is written to disk. Data read back from disk is treated as untrusted and verified (GCM tag, SHA-256, HMAC chain) before use.

## 7. Authentication and password security

*Module: `auth.py` (Bilgehan).*

- **Password hashing.** Passwords are stored only as Argon2id hashes (time cost 3, 64 MiB, parallelism 4) with a random salt embedded in each hash. Hashes are upgraded on login if the parameters change.
- **Password policy.** 12–128 characters, at least three character classes, not on a common-password list, and not containing the username.
- **Usernames.** Restricted to an ASCII allow-list and case-insensitive.
- **Generic login errors.** A wrong password, an unknown username and a malformed username all return the same message. Unknown usernames still run a dummy Argon2 verification, so timing does not reveal which accounts exist.
- **Lockout.** Five consecutive failures lock the account for 15 minutes, and unknown names are tracked the same way.
- **Sessions.** Tokens are 256-bit random values held only in memory. They expire after 15 minutes idle or 8 hours in total, and are invalidated on logout, which also zeroes the session's key-encryption key.
- **GUI timeout.** The GUI returns to the login screen when a session expires. Its watchdog contacts the backend only after real user inactivity, so the check never extends a session.
- **First administrator.** Created once through `bootstrap_admin`. There are no built-in credentials.

## 8. Role-based access control

*Module: `rbac.py` (Bilgehan).*

| Action | Administrator | Standard User | Auditor |
|---|---|---|---|
| upload | own | own | — |
| list | all files (metadata) | own | all files (metadata) |
| download | own | own | — |
| delete | any | own | — |
| view_audit | yes | — | yes |
| manage_users | yes | — | — |

`AuthService.require_permission(token, action, file_id)` runs at the start of every protected operation. It:

- validates the session;
- re-reads the role from the database, so role changes apply immediately;
- looks up the file owner;
- applies the deny-by-default matrix.

An unknown file and someone else's file produce the same denial. Registration has no role parameter. Privileged roles are assigned only by an administrator, who cannot change their own role. The GUI hides controls a role cannot use, but this is only a convenience: the backend refuses the operation if it is called directly (test ST18).

## 9. AES-256-GCM and envelope encryption

*Modules: `crypto.py`, `file_service.py` (Dumith).*

**Per-file keys.** Each upload gets a fresh 256-bit data-encryption key (DEK) and a 96-bit nonce from the operating system's random number generator. Fresh values matter because reusing a nonce with the same key in GCM breaks both confidentiality and integrity.

**Encryption.** The plaintext is encrypted with AES-256-GCM. The associated data (AAD) binds `file_id`, `owner_id`, `original_name` and `storage_id`, length-prefixed. Swapping ciphertext between files, or relabelling a file in the database, therefore causes decryption to fail.

**Key wrapping.** The DEK is wrapped with the user's key-encryption key (KEK) using AES-256-GCM, with its own nonce and the same AAD. The KEK is derived at login as Argon2id(password, per-user salt) and exists only in session memory. The database stores only the wrapped DEK, the nonces and the metadata.

![Figure 3 — Upload data flow, including the audit rollback](diagrams/02_upload_data_flow.png){.tall}

**Persistence across restarts.** There is no master key, so nothing secret is generated at start-up or stored on disk. Logging in again re-derives the same KEK, so earlier files remain decryptable (tests FT16 and FT17, and manual verification of the Windows build).

**Trade-offs.**

- Administrators cannot decrypt other users' files; the RBAC matrix reflects this.
- A forgotten password means that user's files cannot be recovered.

## 10. SHA-256 integrity verification

The SHA-256 hash of the plaintext is stored at upload. A download passes three independent checks, in this order:

1. Unwrapping the DEK, which verifies the wrap's GCM tag.
2. Decrypting the file, which verifies the GCM tag and AAD.
3. Recomputing SHA-256 and comparing it with the stored hash in constant time.

Only when all checks pass, and the download has been recorded in the audit log, is the plaintext written: first to a temporary file, then moved atomically to the destination. Any failure raises `IntegrityFailure`, nothing is written, the event is audited as `integrity_failure`, and the GUI shows a red security warning. The file list then shows the file's last verification as **FAILED**.

![Figure 4 — Download data flow (verify before release)](diagrams/03_download_data_flow.png){.tall}

## 11. SQLite and encrypted storage

*Modules: `database.py`, `storage.py` (Bledar).*

**Database.** SQLite runs with foreign keys enforced, the WAL journal and `synchronous=FULL`. The tables are:

- `users`: CHECK constraint on role, UNIQUE username;
- `files`: foreign key to `users`, UNIQUE storage id, CHECK on hash length;
- `audit_log`: contiguous sequence numbers and MAC fields.

Every SQL statement is a constant string with `?` parameters. Optional filters use `(? IS NULL OR column = ?)`, and user updates choose from four fixed statements, so user input can never change a statement. Each write runs in an explicit transaction, and database errors reach the GUI only as generic messages.

**Vault.** Each ciphertext is stored as `vault/blob_<32 hex>`. The name is generated by the service and never derived from user input. Paths are resolved only through Bilgehan's `validation.safe_vault_path`, which rejects anything outside the vault. Writes use a temporary file, `fsync` and an atomic rename.

**Data location.** Application data lives in `%LOCALAPPDATA%\FileSecure\`, split into `db\`, `vault\`, `keys\` and `logs\`. This is outside the program folder and outside PyInstaller's temporary directory.

![Figure 5 — Database schema](diagrams/05_database_schema.png){.medium}

## 12. Tamper-evident audit logging

*Module: `audit.py` (Bledar).*

**How records are chained.** `AuditLog.record_event` is the interface the authentication and file services call. Each row's MAC is HMAC-SHA256 over the row's own fields plus the previous row's MAC. Editing any field breaks that row's MAC, and deleting or reordering rows breaks the sequence and the links.

**Key and head anchor.** The 256-bit key is created on first run in `keys\audit.key`, separate from the database, so someone who obtains only the database cannot forge records. After each write, `keys\audit.head` stores the latest sequence number and MAC. This anchor detects deletion of the newest rows, and new rows are numbered after it so a truncation gap stays visible later.

**Viewing and verification.** Both require the `view_audit` permission and are themselves audited. Standard users see only their own events on the dashboard.

**Audit policy (final phase).** Successful upload, download and delete are *fail-closed*: if their audit record cannot be written, the upload is rolled back, the download is not released, or the deleted metadata is restored. Records that describe failures or denials are best effort, because the user is already receiving an error and a second error would hide it; failed writes are logged with non-sensitive identifiers. The log is tamper-evident, not tamper-proof (section 22).

## 13. Input validation

*Module: `validation.py` (Bilgehan).*

The module uses allow-lists for:

- **Usernames and passwords**, as described in section 7.
- **File names.** Names are NFC-normalized and rejected if they contain path separators, `..`, control characters, hidden-file prefixes, Windows device names such as `CON` or `LPT1`, or trailing dots or spaces.
- **File types.** 13 document and image types are allowed. The declared type must match the extension, which blocks names such as `invoice.pdf.exe`.
- **File size.** 1 byte to 25 MiB.
- **Storage identifiers.** Must match `blob_<hex>`.

Error messages never echo the rejected input.

## 14. Secure coding practices

- **Cryptography:** vetted libraries only, and no hard-coded secrets.
- **Authorization:** deny-by-default checks in the service layer on every call (complete mediation).
- **Error handling:** errors are mapped to safe messages (`auth.safe_error_message`, `FileSecureApp.error_message`).
- **Database:** constant parameterized SQL.
- **File writes:** atomic writes, with compensating actions when a later step fails.
- **Fail-secure behaviour:** downloads are verified before release, and protected actions are not completed without an audit record.
- **Responsiveness:** slow work runs on worker threads, and results are applied on the UI thread.
- **Dependencies:** pinned and scanned, with runtime and development dependencies kept separate.
- **Repository hygiene:** `.gitignore` excludes databases, keys, vault data, environments and build output.

## 15. Source code organization and maintainability

In the final phase the single 51 KB `gui.py` was split, along its natural boundaries, into a `gui/` package:

| Module | Contents |
|---|---|
| `theme.py` | Colours, fonts and labels |
| `components.py` | Shared widgets and the `Page` base class |
| `app.py` | Main window, session handling, threading and error display |
| `auth_screens.py` | First-run setup, login and registration |
| `shell.py` | Sidebar navigation |
| Page modules | One module per page |

There are no circular imports, and the long dashboard and user-management constructors were divided into named helper methods. Every module starts with a docstring stating its layer, responsibilities and security boundaries. Security-relevant code carries short comments explaining *why*:

- nonce freshness;
- verify-before-release;
- parameterized SQL;
- generated storage paths;
- GUI visibility versus authorization;
- HMAC chaining;
- the audit key's separate storage;
- rollback.

The visual design is unchanged: the screenshots match except for run-specific data, and the GUI walkthrough passes 24/24. `docs/CODE_GUIDE.md` maps every file and traces start-up, login, upload and download with real function names. It also lists where to make common changes and which security areas must not be altered casually.

## 16. Threat model

The consolidated threat model (`docs/THREAT_MODEL.md`) maps 20 threats to mitigations and passing tests:

- credential attacks;
- session misuse;
- horizontal and vertical privilege escalation;
- bypassing the GUI;
- path traversal;
- SQL injection;
- file, substitution and metadata tampering;
- audit manipulation and disclosure;
- unrecorded protected actions;
- key exposure;
- malicious uploads;
- error leakage;
- vulnerable dependencies.

A fully compromised host is explicitly out of scope.

## 17. Functional and security testing

| Test file | Author / origin | Cases | Result |
|---|---|---|---|
| `test_crypto.py`, `test_integrity.py`, `test_file_service.py` | Dumith (original) | 31 | 31 passed |
| `test_integration.py` (FT01–FT17, ST01–ST20) | Bledar | 46 | 45 passed, 1 skipped |
| `test_auth_supplemental.py`, `test_rbac_supplemental.py`, `test_validation_supplemental.py` | Final phase (supplemental) | 190 | 190 passed |
| `test_audit_failure_handling.py` | Final phase | 9 | 9 passed |
| **Total (final source, Linux)** | | **276** | **275 passed, 1 skipped, 0 failed** |

**Integration tests.** These run the real stack (SQLite, vault, audit chain, authentication and file services) in temporary folders. They cover:

- registration and login;
- upload, ciphertext-only storage, verified download and deletion;
- each role's permissions;
- audit generation;
- persistence across restarts.

**Security tests.** These cover:

- lockout and expired, invalid or reused sessions;
- cross-user access and role escalation;
- malicious names, path traversal and SQL-injection payloads;
- ciphertext, tag, substitution and metadata tampering;
- disallowed and oversized files;
- audit access, modification and truncation;
- direct calls that bypass the GUI.

**Supplemental tests.** Bilgehan's original unit tests (151 according to his documentation) are missing from the combined project. Supplemental tests were therefore written independently against the real interfaces of `auth.py`, `rbac.py` and `validation.py`; they are not presented as his work.

**Skipped case.** The one skipped case is a NUL-byte filename, which cannot exist on disk. The same input is tested directly against the validator.

## 18. Windows testing results

Bledar ran the following on Windows 11 (64-bit, Python 3.14.11) on 12 December 2026, using the build *before* the final code-quality changes:

- **Automated tests:** 76 passed, 1 skipped (14.29 s); the build-time run gave the same result.
- **GUI walkthrough:** 24/24 checks passed, and Windows screenshots were captured.
- **Bandit:** 0 high, 0 medium, 3 low.
- **Runtime dependency scan:** clean.
- **PyInstaller 6.22.3:** built `FileSecure.exe`, which launched successfully.
- **Packaged executable, manual checks:**
  - administrator initialization and login;
  - creation of all three roles;
  - registration;
  - upload of a PDF, download, and opening the downloaded file;
  - successful AES-GCM and SHA-256 verification;
  - the file was still accessible and downloadable after closing and reopening the application.

The final changes (GUI package, audit policy, new tests) were verified on Linux: 275 passed, 24/24 GUI checks, and a Linux PyInstaller bundle that started correctly. **The Windows tests, GUI walkthrough and `build.bat` must be rerun on the final source before submission.** The commands are in `docs/TEST_RESULTS.md` §6.

## 19. Static analysis and dependency scanning

**Bandit** scanned all 14 application modules including the `gui/` package (3,784 lines). It reports 0 high, 0 medium and 1 low finding, with no suppressions. The remaining finding (B105) is a false positive: the dictionary key `"password_hash"` names a column in the constant statement `UPDATE users SET password_hash = ? WHERE user_id = ?`, and no credential appears in the source. Earlier findings were fixed at the source rather than suppressed:

- five SQL-construction warnings, fixed by using constant SQL;
- four silent `except: pass` blocks, fixed with logging and a fail-closed audit policy.

**pip-audit** first reported ten advisories against `cryptography 44.0.2` and one against `pytest 8.3.5`. After upgrading to `cryptography 51.0.1` and `pytest 9.2.0`, both `requirements.txt` and `requirements-dev.txt` report no known vulnerabilities.

## 20. Application screenshots

All screenshots use synthetic data. Windows screenshots come from the pre-refactor build; the final build has the same appearance.

<div class="shots">

![Administrator dashboard: real counts and a live audit-chain check (Windows 11)](screenshots/windows/13_dashboard_administrator.png)

![User management: creating an Auditor; three roles listed (Windows 11)](screenshots/windows/15_user_management.png)

![Standard User dashboard: own activity only, no audit or admin menu (Windows 11)](screenshots/windows/06_dashboard_standard_user.png)

![Upload result: file encrypted with AES-256-GCM, SHA-256 shown (Windows 11)](screenshots/windows/08_upload_success.png)

![Vault contents: the stored blob is ciphertext, not the original text (Windows 11)](screenshots/windows/11_vault_ciphertext_on_disk.png)

![Successful integrity verification on download (final source, Linux test run)](screenshots/linux/10_download_verified.png)

![Unauthorized operation denied: an administrator cannot decrypt another user's file (Windows 11)](screenshots/windows/14_unauthorized_operation_denied.png)

![Tampering detected: download blocked, no plaintext released, event logged (Windows 11)](screenshots/windows/12_integrity_failure_blocked.png)

![Audit log verification: HMAC chain intact (Windows 11)](screenshots/windows/16_audit_log_viewer.png)

![Audit log tampering detected after a direct database edit (Windows 11)](screenshots/windows/20_audit_tampering_detected.png)

![Automated tests on the final source (Linux test environment)](screenshots/linux/24_pytest_results.png)

![Bandit and pip-audit results on the final source](screenshots/linux/25_bandit_results.png)

</div>

## 21. Team responsibilities and contributions

| Member | Actual contribution |
|---|---|
| Bilgehan Tugcu | Authentication, Argon2id hashing and password policy, lockout, sessions, KEK derivation, RBAC matrix and enforcement, input validation, threat-model table (`auth.py`, `rbac.py`, `validation.py`, `auth_access_control.md`). |
| Dumith Chequer Do Couto Bou Habib | AES-256-GCM, envelope encryption, AAD binding, SHA-256 integrity, secure upload/download/delete pipeline, crypto tests, original architecture and data-flow diagrams (`crypto.py`, `integrity.py`, `file_service.py`, `architecture.md`). |
| Bledar Saliko | GUI (`gui/`), entry point, SQLite database, vault storage, HMAC audit log and viewer, integration (`app_context.py`), integration/security/failure tests, Bandit and pip-audit, documentation, Windows packaging and verification. Two documented integration changes to `file_service.py`: list scope for Admin/Auditor, and the fail-closed audit policy. |

**AI assistance:** parts of Bledar's implementation, the supplemental tests and the documentation were produced with an AI assistant (Anthropic's Claude) under Bledar's direction and review. Details are in `docs/BLEDAR_CONTRIBUTION.md`; disclose them as the course policy requires.

## 22. Known limitations

- **Compromised host.** A fully compromised operating system or running process is out of scope.
- **Audit log.** It is tamper-evident, not tamper-proof: someone who can read `keys\audit.key` can rebuild a valid chain, and someone who can write both the database and the head file can truncate it undetected. Authentication events and failure records are best-effort audits.
- **Password-derived keys.** Administrators cannot decrypt other users' files, a forgotten password means lost files, and there is no password change or reset feature yet.
- **Memory.** Wiping secrets from memory is best effort.
- **Deletion.** Deleting a file is not forensic erasure.
- **File types.** The type check uses the extension; file content is not inspected.
- **Verification status.** The final source must still be rebuilt and verified on Windows (section 18).

The full list is in `docs/KNOWN_LIMITATIONS.md`.

## 23. Lessons learned

- **Agreed interfaces made integration small.** Because the team fixed interfaces before coding, the storage layer could implement the teammates' protocols directly, and integration needed only small, documented changes.
- **Integration finds what isolated tests miss.** `list_files` passed its unit tests but contradicted the RBAC matrix for Admin and Auditor.
- **Key-management choices shape features.** The password-derived KEK keeps every key off the disk and makes restarts trivial, but it rules out administrator recovery and makes password reset harder.
- **Security tools point at design questions.** The silent `except: pass` around audit writes looked minor but conflicted with the accountability objective. Fixing it properly required a fail-closed policy, not just a log line.
- **A GUI timeout check can extend the session it monitors.** The watchdog must be driven by real user inactivity.
- **Tamper evidence needs an anchor outside the protected store.** Otherwise truncation goes unnoticed.
- **Readable structure is a security property.** Clear module boundaries and comments make it easier to confirm that every action passes through authorization.

## 24. Conclusion

FileSecure meets the proposal's objectives:

- **Confidentiality:** files are confidential at rest through AES-256-GCM with envelope-wrapped per-file keys.
- **Integrity:** tampering, substitution and metadata changes are detected before any plaintext is released.
- **Access control:** every operation is authenticated and authorized in the service layer under a deny-by-default, three-role policy.
- **Accountability:** security events are recorded in an HMAC-chained log whose modification is detectable, and protected actions are not completed without a record.

These controls are verified by 275 automated tests, an automated GUI walkthrough, static analysis and dependency scanning, plus manual tests of the Windows build. The source is organized and documented so another developer can maintain it, and the remaining limitations are stated openly.

## 25. References

- NIST SP 800-38D, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, 2007.
- RFC 9106, *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*, 2021.
- NIST FIPS 180-4, *Secure Hash Standard (SHS)*, 2015.
- RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*, 1997.
- Documentation for the libraries and tools used: pyca/cryptography (AESGCM), argon2-cffi, Python standard library (`sqlite3`, `hmac`, `secrets`), CustomTkinter, pytest, Bandit, pip-audit, PyInstaller.

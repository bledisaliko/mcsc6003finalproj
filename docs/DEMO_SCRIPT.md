# FileSecure — Demonstration Script (about 12–15 minutes)

## Before the presentation

1. Close FileSecure. Create a fresh demo environment:
   `python setup_demo.py --data-dir demo_data` → creates the Administrator (`demo.admin`), Standard User (`demo.user`), Auditor (`demo.auditor`) with passwords you type, and synthetic files in `demo_samples\`.
2. Start: `python main.py --data-dir demo_data` (or the exe with `--data-dir demo_data` from a terminal).
3. Have a terminal open in the project folder for steps 7, 11 and 14. Note your passwords somewhere private, not on the slides.

## Script

| # | Do | Say (key points) |
|---|---|---|
| 1 | Title slide | FileSecure: a desktop vault that keeps files confidential, detects tampering, and records who did what. Python, CustomTkinter, SQLite. Three modules from three members, integrated into one app. |
| 2 | CIA slide | **Confidentiality**: AES-256-GCM. **Integrity**: GCM tag + SHA-256. **Availability** within a local app: persistent storage, restart-safe keys. Plus authentication, RBAC, accountability (audit log). |
| 3 | Architecture diagram (`ARCHITECTURE_IMPLEMENTED.md` §1) | Four layers. The GUI only displays; every request goes with a session token to the service layer, which checks the session and role on every call. |
| 4 | Show login screen | Passwords are checked by Argon2id; wrong user and wrong password give the same message. |
| 5 | Log in as `demo.user` | Sidebar shows user and role; only Dashboard, My Files, Upload — no audit or admin. |
| 6 | Upload `demo_samples\project_plan.txt` | Validation (type, size, name) → SHA-256 → new random key for this file → AES-256-GCM → key wrapped with my password-derived key → only ciphertext stored. Point at the SHA-256 in the result. |
| 7 | Terminal: `dir %LOCALAPPDATA%\FileSecure\...` is not needed — open `demo_data\vault\` and open the `blob_…` file in Notepad | The vault file has a random name and unreadable content: no file name, no key, no plaintext. |
| 8 | My Files → Download to Desktop | Released only after the GCM tag and SHA-256 both match. Status turns **Verified**. |
| 9 | Open both files side by side (or `certutil -hashfile file SHA256` on both) | Downloaded file is identical to the original. |
| 10 | Log out, log in as `demo.admin`, All Files → select the user's file → Download | **Access denied.** The admin can see metadata but the file is encrypted under the owner's key, and RBAC denies it. The GUI didn't decide this — the backend did. |
| 11 | As `demo.user`: upload `tamper_test.txt`. Close the app. Terminal: `python tools\tamper_demo.py --data-dir demo_data --file tamper_test.txt`. Restart, log in, download it | Red **SECURITY WARNING**: tampering detected, no plaintext released, event logged, status **FAILED**. |
| 12 | Log in as `demo.auditor` | Read-only: All Files (metadata), Audit Logs. No upload/download/delete. |
| 13 | Audit Logs: filter Outcome = `integrity_failure`, then **Verify audit chain** | Every action is logged with time, user, event, outcome. Each record carries an HMAC that includes the previous record's HMAC, so editing or deleting any record breaks the chain. Green = intact. |
| 14 | Optional: close app, `python tools\tamper_demo.py --data-dir demo_data --audit`, restart, verify again | Red banner: "record was modified", with the record number. |
| 15 | Show `docs\TEST_RESULTS.md` / `pytest` output | 275 automated test cases pass (functional FT01–17, security ST01–20, unit tests for auth/RBAC/validation, audit-failure tests). Bandit's only finding is a documented false positive, and pip-audit is clean. |
| 16 | Limitations slide (`KNOWN_LIMITATIONS.md`) | Compromised host out of scope; audit log is tamper-evident not tamper-proof; forgotten password = lost files. |
| 17 | Close | Recap of controls: authenticated encryption, envelope keys, integrity checks, Argon2id, RBAC with complete mediation, sessions, HMAC audit chain, input validation, fail-secure behaviour. |

## Bledar's part, in plain words (for the contribution slide)

- **What I built:** the desktop interface (`gui/` package), the SQLite database layer (`database.py`), the encrypted vault folder (`storage.py`), the tamper-evident audit log and its viewer (`audit.py`), and the wiring that connects my teammates' modules (`app_context.py`, `main.py`). I also wrote the integration, security and failure tests, ran Bandit and pip-audit, and did the documentation and Windows packaging.
- **How it connects:** the GUI never decides anything about security. It sends my session token to `FileSecureApp`, which calls Bilgehan's `AuthService` (who am I, what may I do) and Dumith's `FileService` (encrypt, verify). My database and vault store only what their code produces: hashes, wrapped keys and ciphertext.
- **One decision I can explain:** the audit log is a chain. Each record's HMAC includes the previous record's HMAC, and the key is kept outside the database. If someone edits the database directly, "Verify audit chain" shows the exact record. Since the final phase, an upload, download or delete that cannot be recorded is not carried out at all.
- **One problem I found during integration:** Admin and Auditor could only see their own files, because `list_files` always filtered by the caller. The role matrix says they see all file metadata, so I made a small, documented fix in `file_service.py`.
- **AI assistance:** parts of my implementation and documentation were produced with an AI assistant under my direction (see `BLEDAR_CONTRIBUTION.md`). Be ready to walk through `audit.py` or the upload flow in `docs/CODE_GUIDE.md` §4 yourself.

## Short explanations to study

**Why AES-GCM?** It encrypts and authenticates at once. Decryption checks a 16-byte tag; if one bit of the ciphertext, the tag or the associated data (file id, owner, name) changed, decryption fails and nothing is returned. Plain AES-CBC would decrypt modified data without noticing.

**Why hash passwords instead of encrypting them?** We never need the password back, only to check it. A hash is one-way; encrypted passwords could be decrypted by anyone who gets the key. Argon2id is deliberately slow and memory-hard, with a random salt per user, so stolen hashes are expensive to crack.

**Why SHA-256 as well?** It is a second, independent check on the original content: the hash of the plaintext is stored at upload and recomputed after decryption. It also gives a fingerprint you can show and compare (e.g. with `certutil`).

**What does envelope encryption do?** Each file has its own random key (DEK). The DEK is encrypted ("wrapped") with a key-encryption key (KEK) derived from the owner's password. Only wrapped DEKs are stored. One leaked file key exposes one file; the KEK never touches the disk.

**What does RBAC do?** Permissions belong to roles (Administrator, Standard User, Auditor), not individuals. Every request is checked against a deny-by-default matrix plus file ownership — least privilege and separation of duties (the auditor can review but not change anything).

**Why does session expiry matter?** An unattended, logged-in app is an open door. Sessions end after 15 minutes idle or 8 hours total, and a token cannot be reused after logout.

**How is audit tampering detected?** Each record's HMAC (keyed with a secret stored outside the database) covers its content and the previous record's HMAC. Changing, deleting or reordering a record breaks the chain; a separate head file catches deletion of the newest records.

**Why doesn't the GUI enforce security?** The GUI can be bypassed (another script can call the backend). So the backend checks every call (complete mediation); hiding buttons is just convenience. Test ST18 proves direct calls are refused.

**How are confidentiality and integrity protected end to end?** Only ciphertext and wrapped keys are on disk; keys live in memory during a session; every download is verified (GCM tag, AAD, SHA-256) before any plaintext is written; failures are blocked and logged.

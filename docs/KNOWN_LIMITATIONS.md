# FileSecure — Known Limitations

## Security model limits

1. **Compromised host is out of scope.** Malware running as the user, or an administrator of the computer, can read process memory (KEKs, DEKs, plaintext during encryption/decryption), log keystrokes or modify the program. FileSecure does not defend against this.
2. **Audit log is tamper-evident, not tamper-proof.** The HMAC key (`keys/audit.key`) is stored on the same machine, outside the database. Anyone who can read that key can rebuild a valid chain after editing records. Anyone who can write both the database and `keys/audit.head` can truncate the log without detection. Deleting the whole data directory is not prevented. Protecting the key with Windows DPAPI or an external log sink would raise the bar.
3. **Password-derived keys.** Each user's KEK is derived from their password (Argon2id), so:
   - Administrators and auditors cannot decrypt other users' files (by design; RBAC matches this).
   - A forgotten password means that user's files are unrecoverable. There is no password change or reset feature yet; adding one requires re-wrapping every DEK the user owns.
   - Changing a user's role does not change who can decrypt their files.
4. **Memory wiping is best effort.** `auth._wipe` zeroes the session KEK buffer, but Python may keep other copies of keys and plaintext in memory until garbage collection.
5. **Deletion is not secure erasure.** Deleting a file removes the ciphertext and metadata; SSD wear levelling, backups or shadow copies may retain old ciphertext (never plaintext).
6. **Downloaded files are plaintext.** After a verified download the file at the chosen destination is unprotected by FileSecure.
7. **Local denial of service via lockout.** Anyone can lock a known username for 15 minutes by entering wrong passwords; an administrator can unlock it.
8. **Sessions are in memory.** Closing the app logs everyone out. This is intended for a single-user desktop app.
9. **"Last verification" is historical.** The file list shows the result of the most recent download attempt (taken from the audit log). A file tampered with after that download still shows its old result until it is downloaded again.
10. **File type check is by extension.** Content is not inspected (no magic-byte or malware scanning); every file is stored encrypted and never executed.

## Implementation notes

- **Audit availability policy:** successful upload, download and delete are fail-closed (not completed if their audit record cannot be written). Failure/denial records, file listings and authentication events (`auth.py`) are best effort: if the audit write fails, the operation's own result stands and the failure is written to the diagnostic log. A login can therefore succeed while the audit log is unavailable; the gap is visible in `logs\filesecure.log`.
- **Delete ordering:** if the vault blob cannot be removed after the metadata and audit record are committed, the delete still counts as done (the wrapped key is gone, so the blob is undecryptable); an `orphan=<storage id>` record and a log warning identify the leftover file for manual removal. The same applies to a failed cleanup after an upload metadata error.
- **Download write after audit:** the download success record is written just before the file is written; if the disk write itself then fails, a `download/failure` record follows. The log can therefore show both records for one attempt.
- When a protected file action is denied, two audit rows are written: `denied` (from `auth.require_permission`, with the actor) and `failure` (from `file_service`, without the actor, because no session context was returned). Both are accurate; the second is redundant.
- Data directory permissions: on Windows the default `%LOCALAPPDATA%\FileSecure` inherits the per-user ACL of the profile; no extra ACLs are set. On Linux/macOS the folders are set to `0700`.
- Optional file sharing is not implemented (the RBAC `share` action is granted to no role).

## Verification gaps (as of 2026-12-12)

- The pre-refactor build was verified on Windows 11 by Bledar (tests, GUI walkthrough, packaged exe). The **final source** (GUI package split, audit policy, new tests) has been verified on Linux only; the Windows tests, walkthrough and `build.bat` must be rerun (`docs/TEST_RESULTS.md` section 6).
- Bilgehan's original unit tests (`tests/test_auth.py`, `test_rbac.py`, `test_validation.py`, `auth_fakes.py`) are missing; independent supplemental tests cover the same modules but are not his work.
- No clean-machine test of the executable has been done.

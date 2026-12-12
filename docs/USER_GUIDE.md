# FileSecure — User Guide

## Roles

| Role | Can do | Cannot do |
|---|---|---|
| **Administrator** | Upload, download and delete own files; delete any file; see all files' metadata; view and verify the audit log; create users, change roles, unlock accounts | Decrypt other users' files (they are encrypted with the owner's password-derived key); change own role |
| **Standard User** | Upload, download, delete own files; see own recent activity | See other users' files, audit log or user management |
| **Read-Only / Auditor** | See all files' metadata; view, filter and verify the audit log | Upload, download, delete, manage users |

New self-registered accounts are always Standard Users. Only an administrator can create Administrator or Auditor accounts.

## First run

When no administrator exists, FileSecure shows **First-run setup**. Enter a username and a password twice and click **Create administrator**. This screen never appears again once an administrator exists.

## Logging in

Enter username and password, press **Enter** or click **Log in**. **Show password** reveals what you typed. After 5 wrong passwords the account is locked for 15 minutes (an administrator can unlock it sooner). The error message is the same whether the username or the password is wrong.

You are logged out automatically after 15 minutes without activity (and after 8 hours in any case); the app returns to the login screen. **Log out** in the sidebar ends the session immediately.

## Registering

Click **Create an account**. The password rules update as you type: at least 12 characters, at least 3 of lowercase / uppercase / digits / symbols, not a common password, and not containing the username. Usernames are 3–32 characters, start with a letter and use letters, digits, `.`, `_`, `-`.

## Dashboard

Shows the number of files you can access, how many passed or failed verification on their last download, your session status (or, for Admin/Auditor, the result of a live audit-chain check), recent activity (your own for Standard Users, everyone's for Admin/Auditor) and a summary of how files are protected.

## Uploading

**Upload File → Choose file… → Encrypt & upload.** Allowed types: txt, md, csv, pdf, png, jpg, jpeg, gif, docx, xlsx, pptx, odt, ods; maximum 25 MiB. The file is hashed (SHA-256), encrypted with its own AES-256 key, and only the ciphertext is stored. The result shows the file ID and SHA-256 hash.

## Files

**My Files** (Standard User) or **All Files** (Admin/Auditor) lists name, size, type, owner, upload time and **Last verification**:

- **Verified** (green): the last download passed the AES-GCM tag and SHA-256 checks.
- **FAILED** (red): the last download was blocked because the stored file had been altered.
- **Not yet verified** (grey): the file has not been downloaded yet.

Use the search box to filter by name, type or owner. **Download** (or double-click) asks where to save; the file is written only if every integrity check passes. If a check fails you see a red **SECURITY WARNING**, no file is written, and the event is logged. **Delete** asks for confirmation and removes the encrypted file and its metadata.

## Audit logs (Admin, Auditor)

Filter by event and outcome, click **Refresh**, and click **Verify audit chain** to check every record's HMAC and the chain links. A green banner means the log is intact; a red banner names the first record that fails, which indicates the log was modified outside the app.

## User management (Admin)

Select a user to **Change role** or **Unlock**. Use **Create account** to add a user with any role. Every change is checked by the backend and written to the audit log.

## Where data lives

`%LOCALAPPDATA%\FileSecure\` — `db\` (SQLite), `vault\` (ciphertext only), `keys\` (audit key), `logs\` (diagnostics). Keep this folder private. If you forget your password, your files cannot be recovered.

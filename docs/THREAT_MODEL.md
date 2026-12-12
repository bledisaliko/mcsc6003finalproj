# FileSecure — Threat Model and Mitigations (final)

Consolidates Bilgehan's table (`auth_access_control.md` §8) with the storage, audit and integration controls added by Bledar. Test IDs refer to `docs/TEST_RESULTS.md`; all listed tests passed on 2026-12-12.

**Assets:** file contents (confidentiality, integrity), user credentials, per-file DEKs and session KEKs, file metadata, audit trail, user roles.
**Attacker models:** (A1) another local user of the app; (A2) someone with read/write access to the data folder while the app is closed (stolen disk, malware with file access but no code execution inside FileSecure); (A3) someone calling the backend directly, bypassing the GUI.
**Out of scope:** a fully compromised OS or running process, physical memory attacks, network attackers (the app has no network interface).

| # | Threat | Affected asset | Impact | Implemented mitigation | Test ID(s) | Result |
|---|---|---|---|---|---|---|
| T1 | Online password guessing | Credentials | Account takeover | Lockout after 5 failures for 15 min; Argon2id cost | ST01, `test_lockout_blocks_correct_password_then_expires` | PASS |
| T2 | Username enumeration | Credentials | Targeted attacks | Identical errors, dummy-hash timing, lockout also for unknown names | FT04 | PASS |
| T3 | Offline cracking of a stolen database | Credentials | Password disclosure | Salted Argon2id (64 MiB, t=3); 12+ char policy; no plaintext | FT01, `test_no_secrets_on_disk` | PASS |
| T4 | Session misuse (replay, stale or forged token) | Session / all data | Impersonation | 256-bit random tokens, 15 min idle / 8 h absolute expiry, invalidated on logout; GUI returns to login on expiry | ST02, ST03, ST19 | PASS |
| T5 | Unauthorized access to another user's file | File contents | Confidentiality breach | Ownership check in `require_permission`, deny by default; files encrypted under the owner's KEK | ST04, ST05 | PASS |
| T6 | Privilege escalation (self-register or self-promote) | Roles | Full control | `register` has no role parameter; reserved names; `manage_users` required; no self role change; one-time `bootstrap_admin` | ST06, ST20, `test_rbac_supplemental.py` | PASS |
| T7 | Bypassing the GUI | All | Control bypass | All checks in the service layer; role read from the DB on every call; GUI hiding is cosmetic only | ST18, FT14 | PASS |
| T8 | Path traversal / malicious file names | Vault, host files | File overwrite or disclosure | Filename allow-list (Bilgehan); vault uses generated `blob_<hex>` ids only and `safe_vault_path` containment | ST07, ST07b, ST08 | PASS |
| T9 | SQL injection | DB | Data disclosure or corruption | Constant SQL text with `?` parameters only; allow-listed update columns; strict username format | ST09, `test_db_constraints_...` | PASS |
| T10 | File tampering (ciphertext or tag) | File integrity | Corrupted or malicious content accepted | AES-256-GCM tag + SHA-256 compare before release; nothing written on failure; failure audited and shown | ST10, ST11 | PASS |
| T11 | File substitution | File integrity | Wrong file delivered | AAD binds file_id, owner, name and storage_id | ST12 | PASS |
| T12 | Metadata tampering | File integrity | Misattribution, hash bypass | AAD binding of identity fields; stored SHA-256 recheck | ST13 | PASS |
| T13 | Audit log manipulation (edit, delete, truncate) | Audit trail | Loss of accountability | HMAC-SHA256 chain, key outside DB, head anchor file, numbering continues after a gap | ST17, ST17b | PASS (tamper-evident; see limitations) |
| T14 | Audit log disclosure to unauthorized users | Audit trail | Privacy / reconnaissance | `view_audit` required (Admin, Auditor); users see only their own events on the dashboard; MACs never returned | ST16 | PASS |
| T15 | Encryption key exposure at rest | DEKs, KEKs | Mass decryption | Envelope encryption; KEK only in memory; DEKs stored only wrapped; no hard-coded keys | FT07, `test_no_secrets_on_disk` | PASS |
| T16 | Malicious or oversized uploads | Availability, host | DoS, stored malware | Type allow-list + extension match; 1 B – 25 MiB | ST14, ST15 | PASS |
| T17 | Information leakage through errors | Internals | Reconnaissance | `safe_error_message`; generic DB/storage errors; inputs not echoed | FT04 (generic login error) | PASS |
| T18 | Vulnerable dependencies | Whole app | Known exploits | Pinned versions; pip-audit clean after upgrading `cryptography` to 51.0.1 | pip-audit | PASS |
| T20 | Unrecorded protected actions (audit log unavailable) | Audit trail | Loss of accountability | Upload/download/delete success must be audited first; otherwise rolled back / not released / restored | `test_audit_failure_handling.py` | PASS |
| T19 | Fully compromised host OS | Everything | Total | **Not mitigated** (out of scope) | — | Documented limitation |

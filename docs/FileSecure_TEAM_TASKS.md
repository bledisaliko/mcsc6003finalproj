# FileSecure — Team Tasks & Responsibilities

**Project:** GUI-Based Secure File Storage System with Encryption, Access Control, and Integrity Verification  
**Team:** S1, S2, S3 
**Source:** FileSecure project proposal, November 17, 2026, especially sections 4–9.  
**Status:** Proposed assignment for team agreement.

## 1. Team distribution

| Student | Role | Main responsibility |
|---|---|---|
| S1 | Member — GUI, Storage & Integration | Desktop interface, SQLite, encrypted vault storage, audit logging, integration, functional testing and demo |
| S2 | Member — Authentication & Access Control | Authentication, password security, sessions, RBAC, input validation and threat model |
| S3 | Member — Cryptography & Integrity | AES-256-GCM, key management, SHA-256, secure file operations and architecture diagrams |

Each student develops, tests and documents their own modules. All three contribute to the final report and presentation. S1 coordinates integration; each module owner fixes issues in their own code.

## 2. S1 — GUI, Database, Storage & Integration

**Suggested branch:** `feature/gui-storage`  
**Files owned:** `main.py`, `gui.py`, `database.py`, `storage.py`, `audit.py`, `tests/test_integration.py`

### Development

- [ ] Set up the shared GitHub repository, project directories and initial application entry point.
- [ ] Build the desktop GUI using Tkinter or CustomTkinter (if agreed by the team).
- [ ] Create login, registration and logout screens.
- [ ] Create the dashboard and permission-filtered file listing.
- [ ] Add file selection, upload, download and delete controls.
- [ ] Add sharing controls only if the team implements the optional sharing feature.
- [ ] Display appropriate controls for Admin, Standard User and Read-Only/Auditor roles. GUI visibility must not replace backend permission checks.
- [ ] Display validation errors, permission denials, session expiry and integrity warnings without exposing internal details.
- [ ] Create SQLite schema and parameterized database access for users, file metadata, wrapped keys, hashes and audit records.
- [ ] Implement the vault storage interface using generated file identifiers rather than untrusted filenames. Store ciphertext only.
- [ ] Implement a tamper-evident audit log (for example, HMAC-linked records with a separately protected key); document its limitations, including truncation or full-host compromise.
- [ ] Create an audit log viewer restricted through the backend to Admin/Auditor roles.
- [ ] Connect GUI actions to S2's authentication/authorization services and S3's file services.

### Testing and evidence

- [ ] Test registration, login, logout, upload, listing, download and deletion end to end.
- [ ] Test the complete workflow for each of the three roles.
- [ ] Verify that unauthorized operations are blocked even when called outside the GUI.
- [ ] Verify that audit events are recorded and altered audit entries are detected.
- [ ] Verify that ciphertext, not plaintext, is stored in the vault.
- [ ] Verify the interface handles invalid inputs and corrupted files correctly.
- [ ] Run `pytest`, Bandit and pip-audit; save the actual results and coordinate fixes with module owners.
- [ ] Capture screenshots of successful operations and blocked attacks.

### Documentation and presentation

- [ ] Document the GUI, SQLite schema, vault storage and audit logging design.
- [ ] Compile the test plan, actual results and screenshots from all three members.
- [ ] Combine everyone's report sections and prepare setup instructions.
- [ ] Prepare the demonstration of the integrated application.

**Done when:** The GUI launches, connects to the real security modules, stores encrypted files, shows appropriate results and warnings, and passes the agreed functional tests.

## 3. S2 — Authentication, Authorization & Input Validation

**Suggested branch:** `feature/auth-rbac`  
**Files owned:** `auth.py`, `rbac.py`, `validation.py`, `tests/test_auth.py`, `tests/test_rbac.py`, `tests/test_validation.py`

### Development

- [ ] Implement user registration, login and logout services.
- [ ] Implement salted password hashing with Argon2id or bcrypt using a vetted library.
- [ ] Implement password strength requirements and username validation.
- [ ] Implement account lockout or rate limiting after repeated failed logins.
- [ ] Implement session creation, validation, expiration and invalidation on logout.
- [ ] Define and implement a permission matrix for Admin, Standard User and Read-Only/Auditor.
- [ ] Enforce deny-by-default access and ownership checks in the application/service layer for every protected operation.
- [ ] Prevent users from assigning themselves privileged roles during registration.
- [ ] Implement validation for file names, file sizes and permitted file types.
- [ ] Reject malicious filenames and directory traversal; coordinate safe storage paths with S1.
- [ ] Return safe, consistent errors to the GUI.
- [ ] Call S1's audit service for successful and failed logins, logout, lockout and authorization denials.
- [ ] Coordinate identity and permission checks with S3's file service.

### Testing and evidence

- [ ] Test valid and invalid registration/login attempts and duplicate usernames.
- [ ] Verify stored passwords are salted hashes, not plaintext.
- [ ] Test repeated failed logins and lockout/rate-limiting behavior.
- [ ] Test expired, logged-out and replayed sessions.
- [ ] Test unauthorized access across users and all three roles, including direct backend calls.
- [ ] Test attempts to escalate privileges or self-register as an administrator.
- [ ] Test path traversal, malformed usernames, malicious filenames and invalid size/type inputs.
- [ ] Capture test results and evidence of blocked attacks.

### Documentation and presentation

- [ ] Document authentication, password hashing, session handling, RBAC and validation design.
- [ ] Provide the agreed role-permission matrix.
- [ ] Compile the threat-and-mitigation table using contributions from all three members; map each threat to a mitigation and a test.
- [ ] Demonstrate failed login protection, session expiry and unauthorized access prevention.

**Done when:** Authentication and authorization operate independently of the GUI, unauthorized requests are denied, sessions expire as intended and tests demonstrate the security controls.

## 4. S3 — Encryption, Key Management & File Integrity

**Suggested branch:** `feature/crypto-integrity`  
**Files owned:** `crypto.py`, `integrity.py`, `file_service.py`, `tests/test_crypto.py`, `tests/test_integrity.py`, `tests/test_file_service.py`

### Development

- [ ] Implement AES-256-GCM encryption and decryption with Python's `cryptography` library.
- [ ] Generate a cryptographically secure random 256-bit key for each file and fresh nonces for encryption and key wrapping as required.
- [ ] Implement envelope encryption to wrap file keys using the agreed key-encryption mechanism.
- [ ] Agree on a master-key or credential-derived key design with the team; document how authorized users can retrieve files without storing unwrapped keys or hard-coding secrets.
- [ ] Implement SHA-256 hashing of original file contents.
- [ ] Implement the upload pipeline: validate input, check session and permissions, encrypt, hash, wrap the key, store ciphertext/metadata and audit the operation.
- [ ] Implement the download pipeline: verify session and permissions, unwrap the key, verify the GCM tag during decryption, compare SHA-256 and release the file only after all checks succeed.
- [ ] Bind relevant file identity/metadata to authenticated encryption to help detect file substitution.
- [ ] Implement secure file deletion through the service layer (authorization and removal of stored file/metadata; do not claim forensic secure erasure).
- [ ] Implement permission-filtered file listing through the service layer.
- [ ] Implement sharing only if agreed as an optional feature, including authorized access to the wrapped file key.
- [ ] Deny access and log integrity failures; never return unverified plaintext to the GUI.
- [ ] Integrate S2's session, validation and RBAC functions and S1's storage, database and audit interfaces.

### Testing and evidence

- [ ] Test encryption/decryption round trips for representative file types.
- [ ] Verify correct SHA-256 generation and comparison.
- [ ] Verify unique per-file keys and fresh nonces.
- [ ] Test wrong keys, modified ciphertext and corrupted GCM tags.
- [ ] Test swapped files and altered metadata or hashes.
- [ ] Verify that failed integrity checks prevent plaintext from being released.
- [ ] Verify protected file operations reject unauthorized requests.
- [ ] Capture test results and screenshots demonstrating tampering detection.

### Documentation and presentation

- [ ] Create the layered system architecture diagram.
- [ ] Create upload and download data-flow diagrams and a trust-boundary diagram.
- [ ] Document encryption, envelope key management, SHA-256 and integrity verification.
- [ ] Document key storage assumptions and limitations.
- [ ] Demonstrate encrypted vault contents, successful decryption and blocked retrieval of a tampered file.

**Done when:** Authorized users can encrypt and retrieve files through the real services, unwrapped file keys are not persisted, and tampering or unauthorized access causes retrieval to fail securely.

## 5. Shared project structure

```text
FileSecure/
├── main.py                 # S1
├── gui.py                  # S1
├── database.py             # S1
├── storage.py              # S1
├── audit.py                # S1
├── auth.py                 # S2
├── rbac.py                 # S2
├── validation.py           # S2
├── crypto.py               # S3
├── integrity.py            # S3
├── file_service.py         # S3
├── tests/                  # All members: own tests and integration tests
├── docs/                   # All members: report, diagrams, threat model
├── requirements.txt        # Shared, pinned dependencies
├── .gitignore              # Exclude secrets, vault, database and local config
└── README.md               # Shared setup and demo instructions
```

Runtime database, ciphertext vault, keys and credentials must not be committed to GitHub. Use synthetic test files and test accounts only.

## 6. Agreement before coding (all three students)

- [ ] Confirm Python version (3.11+), GUI library, dependencies and operating system used for the demo.
- [ ] Agree on database tables and fields for users, files, permissions (if needed), and audit records.
- [ ] Agree on the exact role-permission matrix, ownership rules and who may create privileged users.
- [ ] Agree on password and session policies, allowed file types and maximum file size.
- [ ] Agree on key management and audit-log protection before implementing encrypted storage.
- [ ] Decide whether optional file sharing will be implemented. Prioritize required features first.
- [ ] Agree on service function signatures and error types before developing independently.
- [ ] Agree on Git branches, pull requests and the final integration process.

### Suggested service interface (to be finalized together)

| Owner | Suggested function | Purpose |
|---|---|---|
| S2 | `register(username, password)` | Create standard user account |
| S2 | `login(username, password)` | Authenticate and return a session token |
| S2 | `logout(session_token)` | Invalidate session |
| S2 | `require_permission(session_token, action, file_id=None)` | Validate session and enforce permissions |
| S2 | `validate_file(filename, size, file_type)` | Validate upload input |
| S3 | `upload_file(session_token, source_path)` | Authorized encryption and storage |
| S3 | `list_files(session_token)` | Return authorized file metadata |
| S3 | `download_file(session_token, file_id, destination_path)` | Authorized, verified retrieval |
| S3 | `delete_file(session_token, file_id)` | Authorized file deletion |
| S1 | `save_ciphertext(file_id, ciphertext)` / `read_ciphertext(file_id)` | Internal vault storage |
| S1 | `record_event(actor_id, action, outcome, file_id=None)` | Record security event |
| S1 | `view_audit_log(session_token)` | Authorized audit-log access |

Internal storage and crypto primitives are not GUI-facing operations. Every user-facing protected service must validate the session and permission; do not trust a role or user ID supplied by the GUI. Function names and signatures above are proposed coordination aids, not requirements explicitly specified in the proposal.

## 7. Work sequence and integration milestones

| Stage | S1 | S2 | S3 |
|---|---|---|---|
| 1 — Setup | Repository, GUI skeleton, DB schema | Role matrix, auth interface | Crypto interface, key design |
| 2 — Independent development | GUI, database, vault, audit | Auth, sessions, RBAC, validators | Encryption, hashing, key wrapping |
| 3 — Integration | Connect real services to GUI | Integrate permission checks and audit events | Connect secure file service to auth and storage |
| 4 — Security testing | End-to-end tests, scans, screenshots | Credential, session and access tests | Crypto and tampering tests |
| 5 — Submission | Compile report and demo | Threat model and auth section | Diagrams and crypto section |

Each member uses their own branch, submits pull requests, and tests before merging. Temporary development stubs are acceptable for independent work but must be removed before the final demonstration. No deadlines were provided; the team should attach dates to these milestones.

## 8. Final submission checklist

- [ ] Working Python desktop application and version-controlled source code.
- [ ] User registration, login, logout and three roles with backend enforcement.
- [ ] Encrypted uploads, permission-filtered listings, verified downloads and authorized deletion.
- [ ] Secure key management, SHA-256 verification and tamper-evident audit logging.
- [ ] Project report: design, implementation, threat model, test results, limitations and lessons learned.
- [ ] Architecture, upload/download data-flow and trust-boundary diagrams.
- [ ] Test plan, actual results and screenshots of blocked attacks.
- [ ] Threat-and-mitigation table linking threats to tests.
- [ ] Bandit and pip-audit results, including any unresolved findings.
- [ ] README with installation, setup and demo instructions.
- [ ] All three members review the final application and rehearse their own demonstration sections.

## 9. Scope and decisions

The three assignments follow the proposal's Member 1/2/3 split. The named assignments, filenames, branches, service interfaces and work sequence are suggested decisions for team agreement. Audit-log implementation is explicitly assigned to S1; all members produce security events and test their own controls. CustomTkinter is optional; standard Tkinter is sufficient. Sharing is optional according to the detailed scope. Network/cloud deployment, multi-device synchronization, enterprise key-management services and defense against a fully compromised host are outside project scope. Follow course rules for AI-assisted development and disclose assistance where required.

# FileSecure

**A GUI-based secure file storage system with encryption, access control and integrity verification**
MCSC 6003 · Humber Polytechnic · v1.0.0

FileSecure is a Windows desktop application that keeps files in a local encrypted vault.

- **Encryption.** Every file is encrypted with its own AES-256-GCM key. That key is wrapped with a key derived from the owner's password, so nothing secret is stored unencrypted.
- **Integrity.** A download is released only after the GCM tag and a SHA-256 hash both verify.
- **Access control.** Every action is checked against the user's role in the service layer, not in the GUI.
- **Accountability.** Security events go to an HMAC-chained, tamper-evident audit log.

| Administrator dashboard | Tampered file blocked |
|---|---|
| ![Administrator dashboard](docs/screenshots/windows/13_dashboard_administrator.png) | ![Tampering detected](docs/screenshots/windows/12_integrity_failure_blocked.png) |
| **Administrator denied another user's file** | **Audit chain verified** |
| ![Access denied](docs/screenshots/windows/14_unauthorized_operation_denied.png) | ![Audit log](docs/screenshots/windows/16_audit_log_viewer.png) |

## Team

| Member | Responsibility |
|---|---|
| Bilgehan Tugcu | Authentication, password hashing, lockout, sessions, RBAC, input validation (`auth.py`, `rbac.py`, `validation.py`) |
| Dumith Chequer Do Couto Bou Habib | AES-256-GCM, envelope encryption, SHA-256 integrity, secure file service (`crypto.py`, `integrity.py`, `file_service.py`) |
| Bledar Saliko | GUI, SQLite, vault, audit log, integration, testing, scans, documentation, packaging (`gui/`, `main.py`, `app_context.py`, `database.py`, `storage.py`, `audit.py`, `config.py`) |

Detailed attribution, including integration changes and the AI-assistance disclosure, is in [docs/BLEDAR_CONTRIBUTION.md](docs/BLEDAR_CONTRIBUTION.md).

## Security features

| Control | Implementation |
|---|---|
| Confidentiality | AES-256-GCM with a random 256-bit key and 96-bit nonce per file. The key is wrapped (AES-GCM) with a per-user key derived as Argon2id(password, salt), held in memory only |
| Integrity | GCM tag; associated data binds file id, owner, name and storage id; SHA-256 of the plaintext is re-checked before release |
| Authentication | Argon2id hashes, 12+ character password policy, lockout after 5 failures, generic error messages, 15-minute idle and 8-hour absolute sessions |
| Authorization | Deny-by-default RBAC plus ownership checks on every service call; three roles (Administrator, Standard User, Read-Only/Auditor) |
| Accountability | HMAC-SHA256 chained audit log, with its key and head anchor stored outside the database. Upload, download and delete are not completed if they cannot be audited |
| Input validation | Allow-lists for usernames, file names, 13 file types and a 25 MiB size limit; vault paths cannot leave the vault folder |

## Technology and architecture

Python 3.11+, CustomTkinter, `cryptography`, `argon2-cffi`, SQLite, pytest, Bandit, pip-audit, PyInstaller.

The code has four layers:

1. **GUI (`gui/`)** displays results only.
2. **Service layer** (`app_context`, `auth`, `rbac`, `validation`, `file_service`) checks the session, role and input on every request.
3. **Crypto layer** (`crypto`, `integrity`).
4. **Storage layer** (`database`, `storage`, `audit`).

Diagrams: [docs/ARCHITECTURE_IMPLEMENTED.md](docs/ARCHITECTURE_IMPLEMENTED.md).

```text
main.py, app_context.py, config.py       entry point, wiring, data paths
auth.py, rbac.py, validation.py          authentication, roles, input validation (Bilgehan)
crypto.py, integrity.py, file_service.py encryption, integrity, file pipeline (Dumith)
database.py, storage.py, audit.py        SQLite, vault, audit chain (Bledar)
setup_demo.py                            demo accounts and synthetic files
gui/                                     interface: theme, components, app window, screens, pages
tests/                                   pytest suites (276 cases)
tools/                                   GUI walkthrough, tamper demo, report build script
assets/                                  icon
docs/                                    report, guides, diagrams, screenshots/, evidence/
run.bat, build.bat, FileSecure.spec      launch and packaging
```

## Install and run

**Windows executable:** extract `03_FileSecure_Windows.zip`, then double-click `FileSecure\FileSecure.exe`. If SmartScreen warns, choose *More info → Run anyway*. Create the administrator on the first-run screen. To build the executable yourself, run `build.bat`.

**From source (Python 3.11+):** double-click `run.bat`, or:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py                                # data in %LOCALAPPDATA%\FileSecure
python setup_demo.py --data-dir demo_data     # optional demo environment
```

## Tests and security scans

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest tests -v
bandit -r gui main.py app_context.py config.py database.py storage.py audit.py setup_demo.py auth.py crypto.py file_service.py integrity.py rbac.py validation.py
pip-audit -r requirements.txt
pip-audit -r requirements-dev.txt
python tools\gui_walkthrough.py docs\screenshots\windows
```

**Final source** (Linux test environment, 12 December 2026):

- Tests: 275 passed, 1 skipped, 0 failed
- GUI walkthrough: 24/24 checks passed
- Bandit: 0 high, 0 medium, 1 low (a documented false positive)
- pip-audit: no known vulnerabilities

**Pre-refactor build** (Windows 11): 76 passed, GUI walkthrough 24/24, executable tested manually.

Details are in [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).

## Documentation

| Document | Contents |
|---|---|
| [Project report (PDF)](docs/PROJECT_REPORT.pdf) · [source](docs/PROJECT_REPORT.md) | Final academic report |
| [Code guide](docs/CODE_GUIDE.md) | Where everything is, execution flows, how to change things |
| [Architecture](docs/ARCHITECTURE_IMPLEMENTED.md) · [original design](docs/architecture.md) | System, data-flow and trust-boundary diagrams, schema |
| [Threat model](docs/THREAT_MODEL.md) · [Auth & access control](docs/auth_access_control.md) | Threats, mitigations, tests; RBAC design |
| [Test results](docs/TEST_RESULTS.md) | Actual results, scans, Windows checklist |
| [Installation guide](docs/INSTALLATION_GUIDE.md) · [User guide](docs/USER_GUIDE.md) | Setup and use |
| [Demo script](docs/DEMO_SCRIPT.md) | Presentation walkthrough and explanations |
| [Presentation guide](docs/PRESENTATION_GUIDE.md) | Slide assignments, timing, live demo and Q&A for the final presentation |
| [Known limitations](docs/KNOWN_LIMITATIONS.md) | What FileSecure does not protect against |
| [Contributions](docs/BLEDAR_CONTRIBUTION.md) · [Team tasks](docs/FileSecure_TEAM_TASKS.md) · [Proposal](docs/Project_Proposal_FileSecure-1.pdf) | Attribution and original planning |
| [GitHub guide](docs/GITHUB_GUIDE.md) | Publishing steps |

## Known limitations

- A fully compromised host is out of scope.
- The audit log is tamper-evident, not tamper-proof.
- A forgotten password makes that user's files unrecoverable.
- There is no password reset and no file sharing.

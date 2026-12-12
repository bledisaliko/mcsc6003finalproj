# FileSecure — Architecture & Data-Flow Diagrams (Dumith / Crypto & Integrity)

These diagrams reflect the **default design** implemented in `crypto.py`, `integrity.py`, and `file_service.py` (envelope encryption, per-file DEK, per-session KEK in memory). Confirm with the team: if Admin/Auditor must decrypt other users' files, switch to a master-key-wrapped-per-user variant.

## 1. Layered system architecture

```mermaid
flowchart TB
    subgraph L1["Presentation Layer (Bledar)"]
        GUI[Tkinter / CustomTkinter GUI<br/>login, register, dashboard,<br/>upload / download / delete / audit view]
    end

    subgraph L2["Application / Security Services"]
        AUTH[Auth, RBAC, Validation<br/>Bilgehan: auth.py / rbac.py / validation.py<br/>session creation/expiry, permission checks, input validation]
        FS[Secure File Service<br/>Dumith: file_service.py<br/>orchestrates authz, crypto, integrity, storage, audit]
    end

    subgraph L3["Crypto & Integrity (Dumith)"]
        CRYPTO[crypto.py<br/>AES-256-GCM encrypt/decrypt<br/>per-file DEK + fresh nonces<br/>DEK wrap/unwrap]
        INT[integrity.py<br/>SHA-256 hash / verify<br/>constant-time comparison]
    end

    subgraph L4["Local Protected Storage (Bledar)"]
        DB[(SQLite metadata DB<br/>users, file records, wrapped DEKs,<br/>nonces, hashes, audit records)]
        VAULT[(Encrypted vault / file storage<br/>ciphertext only)]
        AUDIT[audit.py<br/>tamper-evident audit log]
    end

    GUI -->|session_token + requests| AUTH
    GUI -->|session_token + file operations| FS
    FS -->|require_permission / validate_file| AUTH
    FS --> CRYPTO
    FS --> INT
    FS -->|save/read/delete ciphertext| VAULT
    FS -->|file metadata CRUD| DB
    FS -->|record_event| AUDIT
    AUTH -->|auth/session events| AUDIT
```

## 2. Upload data-flow (encrypt-then-store)

```mermaid
flowchart TD
    U1[User selects file in GUI] --> U2[Auth: require_permission<br/>session_token, action = upload]
    U2 -->|denied/invalid| UERR[Deny + audit failure<br/>no file stored]
    U2 -->|allowed| U3[Validate filename / size / type]
    U3 -->|invalid| UERR
    U3 --> U4[Read plaintext bytes<br/>compute SHA-256 over original content]
    U4 --> U5[Generate per-file 256-bit DEK<br/>+ fresh 96-bit nonce]
    U5 --> U6[AES-256-GCM encrypt plaintext<br/>AAD binds file_id, owner_id,<br/>original_name, storage_id]
    U6 --> U7[Wrap DEK with session KEK<br/>AES-256-GCM + fresh wrap nonce<br/>KEK remains in memory only]
    U7 --> U8[Save ciphertext to vault<br/>storage_id, not untrusted filename]
    U8 --> U9[Store metadata in DB<br/>wrapped DEK, nonces, SHA-256,<br/>owner, identity fields]
    U9 --> U10[Audit upload success]
    U10 --> U11[Return safe metadata to GUI<br/>no keys / no plaintext]
```

## 3. Download data-flow (verify-before-release)

```mermaid
flowchart TD
    D1[User requests download] --> D2[Auth: require_permission<br/>session_token, action = download, file_id]
    D2 -->|denied/invalid| DERR[Deny + audit failure<br/>no plaintext released]
    D2 -->|allowed| D3[Load metadata + ciphertext]
    D3 --> D4[Unwrap DEK with session KEK<br/>AES-256-GCM verifies wrap]
    D4 -->|unwrap fails| DINT[Integrity/auth failure]
    D4 --> D5[AES-256-GCM decrypt ciphertext<br/>verifies tag + AAD]
    D5 -->|decrypt fails| DINT
    D5 --> D6[Recompute SHA-256 over plaintext<br/>constant-time compare to stored hash]
    D6 -->|mismatch| DINT
    D6 -->|all checks pass| D7[Write plaintext to destination<br/>only after verification]
    D7 --> D8[Audit download success]
    DINT --> D9[Audit integrity_failure / denied<br/>raise safe error]
    D9 --> DERR
```

## 4. Trust-boundary diagram

```mermaid
flowchart LR
    subgraph TB1["Untrusted / Less Trusted"]
        USER[Local user / operator]
        INPUT[Untrusted inputs<br/>usernames, passwords, filenames,<br/>file bytes, file paths, tokens]
        FSYS[User-selected source / destination paths]
    end

    subgraph TB2["Trusted Application Boundary (local process)"]
        GUI[GUI layer]
        SVC[Auth/RBAC/Validation + FileService]
        CRYPTO[Crypto + Integrity modules]
        MEM[(Memory only, transient<br/>session context, KEK, unwrapped DEK,<br/>plaintext during encrypt/decrypt)]
    end

    subgraph TB3["Local Persistent Storage (sensitive)"]
        DB[(SQLite DB<br/>metadata, wrapped DEKs,<br/>nonces, hashes, audit records)]
        VAULT[(Vault storage<br/>ciphertext blobs only)]
        LOG[(Audit log)]
    end

    USER -->|actions| GUI
    INPUT --> GUI
    FSYS --> GUI
    GUI -->|service calls with session_token| SVC
    SVC --> CRYPTO
    SVC <--> MEM
    CRYPTO <--> MEM
    SVC -->|wrapped keys + metadata only| DB
    SVC -->|ciphertext only| VAULT
    SVC -->|security events| LOG

    NOTE[Trust boundary: validate/authz before crypto or storage access.<br/>Never trust GUI-supplied identity/role.<br/>No hard-coded secrets. No unwrapped keys persisted.<br/>Out of scope: fully compromised host/OS, cloud sync, forensic erasure.]
```

## Key-management notes (default)

- **Per-file DEK:** random 32-byte key generated for each upload.
- **File encryption:** AES-256-GCM with fresh 96-bit nonce per encryption; AAD binds file identity/metadata to detect substitution/tampering.
- **Envelope encryption:** DEK is wrapped with a 32-byte KEK using AES-256-GCM + fresh wrap nonce.
- **KEK handling (default):** KEK is available only in trusted session context (memory) after authentication; unwrapped DEKs/KEKs are never written to DB, vault, logs, or source.
- **Integrity:** SHA-256 of original plaintext is stored and rechecked after authenticated decryption; any failure denies release.
- **Decision needed:** if Admin/Auditor must decrypt files owned by other users, replace per-session owner KEK flow with a master-key-wrapped-per-user design (team agreement required).

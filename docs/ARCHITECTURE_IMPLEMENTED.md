# FileSecure — Implemented Architecture and Diagrams

These diagrams describe the final integrated application. Dumith's original design diagrams are kept unchanged in `architecture.md`; the upload and download pipelines below match his design, with the concrete storage, audit and GUI components filled in. Diagrams are Mermaid (renders on GitHub; editable as text). `docs/diagrams/` holds the rendered PNGs used in the report and their `.mmd` sources; diagrams 2 and 3 there are compact versions of the ones below.

## 1. System architecture (layers and modules)

```mermaid
flowchart TB
    subgraph P["Presentation layer — gui/ package (Bledar)"]
        GUI["CustomTkinter window<br/>Setup · Login · Register · Dashboard · Files · Upload · Audit · Users<br/>no security decisions"]
    end
    subgraph S["Application / service layer"]
        APP["app_context.FileSecureApp (Bledar)<br/>composition root + GUI facade"]
        AUTH["auth.AuthService (Bilgehan)<br/>Argon2id, lockout, sessions, KEK,<br/>require_permission"]
        RBAC["rbac.py (Bilgehan)<br/>deny-by-default matrix"]
        VAL["validation.py (Bilgehan)<br/>input allow-lists, safe_vault_path"]
        FS["file_service.FileService (Dumith)<br/>upload / list / download / delete"]
    end
    subgraph C["Cryptographic layer (Dumith)"]
        CR["crypto.py<br/>AES-256-GCM, DEK wrap/unwrap, AAD"]
        IN["integrity.py<br/>SHA-256, constant-time compare"]
    end
    subgraph D["Storage layer (Bledar)"]
        DB[("database.py → SQLite<br/>users · files · audit_log")]
        V[("storage.Vault<br/>vault/blob_&lt;hex&gt; ciphertext")]
        AU["audit.AuditLog<br/>HMAC-SHA256 chain"]
        K[("keys/audit.key<br/>keys/audit.head")]
    end
    GUI -->|session token + request| APP
    APP --> AUTH
    APP --> FS
    APP --> AU
    AUTH --> RBAC
    AUTH --> VAL
    AUTH -->|UserStore| DB
    AUTH -->|record_event| AU
    FS -->|require_permission| AUTH
    FS -->|validate_file| VAL
    FS --> CR
    FS --> IN
    FS -->|FileRecordStore| DB
    FS -->|StorageService| V
    FS -->|record_event| AU
    AU -->|rows| DB
    AU -->|key + head anchor| K
    V -->|safe_vault_path| VAL
```

## 2. Upload data flow

```mermaid
flowchart TD
    A[User picks file in Upload page<br/>gui/files.py] --> B[FileSecureApp.upload_file token, path]
    B --> C{AuthService.require_permission<br/>valid session? role may upload?}
    C -- no --> X1[AuthError / PermissionDenied<br/>audit: upload denied/failure<br/>GUI banner]
    C -- yes --> D{validation.validate_file<br/>name allow-list, type, ≤25 MiB}
    D -- invalid --> X2[ValidationError<br/>audit: upload failure]
    D -- ok --> E[SHA-256 of plaintext]
    E --> F[New 256-bit DEK + 96-bit nonce<br/>AES-256-GCM encrypt, AAD = file_id, owner, name, storage_id]
    F --> G[Wrap DEK with session KEK<br/>AES-256-GCM, fresh nonce]
    G --> H[Vault.save_ciphertext blob_&lt;hex&gt;<br/>atomic write, ciphertext only]
    H --> I[Database.create_file_record<br/>wrapped DEK, nonces, SHA-256, owner, created_at]
    I -- DB error --> X3[delete blob, StorageError]
    I --> J{AuditLog.record_event upload success<br/>HMAC chained}
    J -- audit unavailable --> X4[roll back metadata + blob<br/>AuditUnavailable]
    J --> K[GUI shows file id + SHA-256]
```

## 3. Download data flow (verify before release)

```mermaid
flowchart TD
    A[User selects file, chooses destination] --> B{require_permission download, file_id<br/>session + role + ownership}
    B -- no --> X1[PermissionDenied<br/>audit: download denied<br/>GUI: Access denied]
    B -- yes --> C[Load metadata from SQLite + ciphertext from vault]
    C --> D{Unwrap DEK with session KEK<br/>GCM verifies wrap + AAD}
    D -- fail --> X2[IntegrityFailure]
    D -- ok --> E{AES-256-GCM decrypt<br/>tag + AAD check}
    E -- fail --> X2
    E -- ok --> F{SHA-256 of plaintext == stored hash?}
    F -- no --> X2
    F -- yes --> H{audit: download success<br/>written before release}
    H -- audit unavailable --> X3[AuditUnavailable<br/>nothing written]
    H -- recorded --> G[Write to temp file, os.replace to destination<br/>listing shows Verified]
    X2 --> Y[audit: download integrity_failure<br/>nothing written<br/>GUI: red SECURITY WARNING + dialog<br/>listing shows FAILED]
```

## 4. Trust boundaries

```mermaid
flowchart LR
    subgraph U["Untrusted"]
        USER[Local user input<br/>usernames, passwords, file names,<br/>file bytes, chosen paths]
        DISK[(Data folder at rest<br/>can be read/edited while app is closed)]
    end
    subgraph T["Trusted: FileSecure process"]
        GUI[GUI<br/>display only]
        SVC[Service layer<br/>auth · RBAC · validation · FileService · AuditLog]
        MEM[(Memory only<br/>session KEK, DEKs, plaintext)]
    end
    subgraph PS["Protected persistent storage (%LOCALAPPDATA%\\FileSecure)"]
        DB[(db/ SQLite<br/>hashes, wrapped DEKs, metadata, audit rows)]
        VAULT[(vault/ ciphertext only)]
        KEYS[(keys/ audit HMAC key + head)]
    end
    USER -->|boundary 1: validated + authorized| GUI
    GUI -->|token + request| SVC
    SVC <--> MEM
    SVC -->|boundary 2: only wrapped keys,<br/>ciphertext, MACs leave memory| DB
    SVC --> VAULT
    SVC --> KEYS
    DISK -. tampering detected by GCM tag,<br/>SHA-256, AAD and audit HMAC .-> SVC
```

Boundary 1: nothing from the GUI is trusted for identity or role; every request carries the session token and is re-checked. Boundary 2: no plaintext, unwrapped key, password or token is written to disk. Data read back from disk is treated as untrusted and verified (GCM, SHA-256, HMAC chain) before use.

## 5. Database schema

```mermaid
erDiagram
    users ||--o{ files : owns
    users {
        TEXT user_id PK
        TEXT username UK "lower-case canonical"
        TEXT password_hash "Argon2id"
        BLOB kek_salt "16 bytes"
        TEXT role "CHECK admin|user|auditor"
        INTEGER failed_attempts
        REAL locked_until
        REAL created_at
    }
    files {
        TEXT file_id PK
        TEXT storage_id UK "vault blob name"
        TEXT owner_id FK
        TEXT original_name
        TEXT file_type
        INTEGER size
        TEXT sha256 "64 hex"
        BLOB enc_nonce
        BLOB wrapped_dek "DEK || tag, wrapped with KEK"
        BLOB wrap_nonce
        INTEGER key_version
        INTEGER aad_version
        REAL created_at
    }
    audit_log {
        INTEGER seq PK "contiguous"
        REAL ts
        TEXT actor_id
        TEXT action
        TEXT outcome
        TEXT file_id
        TEXT details "sanitized, ≤200 chars"
        TEXT prev_mac
        TEXT mac "HMAC-SHA256"
    }
```

## 6. Key management summary

| Key | Generated | Stored | Protects |
|---|---|---|---|
| Password hash | Argon2id (t=3, 64 MiB, p=4), random salt | `users.password_hash` | Login verification |
| KEK (per user) | Argon2id(password, `kek_salt`) at each login | Memory only, wiped on logout/expiry | Wraps that user's DEKs |
| DEK (per file) | `os.urandom(32)` at upload | Only wrapped (`files.wrapped_dek`) | File contents (AES-256-GCM) |
| Audit HMAC key | `secrets.token_bytes(32)` on first run | `keys/audit.key` (not in DB) | Audit chain MACs |

Restart behaviour: no master key exists, so nothing is regenerated at launch. Logging in again re-derives the same KEK from the password and stored salt, so earlier files stay decryptable (tests FT16/FT17).

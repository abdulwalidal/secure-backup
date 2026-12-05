# How Secure Backup Works

> Technical reference: how Secure Backup stores, encrypts, syncs and restores data.
> For setup and day-to-day use, see the [README](../README.md).

## System Architecture

The following diagram illustrates the relationship between the desktop presentation layer, Tauri IPC security boundary, native Rust services, local storage, and remote cloud infrastructure:

```mermaid
graph TD
    subgraph UI ["Desktop Presentation Layer"]
        A["React + TypeScript (Vite, Tailwind CSS)"]
    end

    subgraph IPC ["Tauri 2 IPC Boundary"]
        B["Input Validation & Strongly Typed Commands"]
    end

    subgraph RustCore ["Rust Core Services"]
        C["Backup Engine<br/>(walkdir scan, streaming SHA-256)"]
        D["Crypto Engine<br/>(Argon2id KDF, AES-256-GCM)"]
        E["Restore Engine<br/>(Path validation, integrity checks)"]
        F["Database Layer<br/>(SQLite / rusqlite)"]
        G["Cloud Provider Trait<br/>(Google Drive REST v3)"]
    end

    subgraph LocalStorage ["Local Host Filesystem"]
        H[("Local SQLite Database<br/>~/.local/share/secure-backup/backup.db")]
        I["Local Backup Snapshots<br/>~/.local/share/secure-backup/backups/"]
    end

    subgraph RemoteCloud ["Remote Cloud Storage"]
        J["Google Drive Vault<br/>'Secure Backup Vault'"]
    end

    A <-->|Tauri IPC Invoke / Events| B
    B --> C
    B --> E
    B --> G
    C --> D
    C --> F
    C --> I
    D --> I
    E --> D
    E --> F
    F <--> H
    G <-->|OAuth 2.0 PKCE / HTTPS Multipart| J
```

For detailed component descriptions, see [ARCHITECTURE.md](ARCHITECTURE.md).

---

## How It Works

### Backup Data Flow

When initiating an encrypted backup, the source files are processed strictly in local memory and filesystem storage before any network transfer takes place:

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Webview as UI (Webview)
    participant Core as Rust Backup Engine
    participant Crypto as Crypto Engine (AES-GCM / Argon2id)
    participant DB as Local SQLite Ledger
    participant Cloud as Google Drive API

    User->>Webview: Select source directory & enter passphrase
    Webview->>Core: invoke("create_backup", { path, passphrase })
    Core->>Core: Scan directory (apply exclusions, skip vault)
    Core->>Crypto: Derive 256-bit key via Argon2id (random 16B salt)
    loop Each file
        Core->>Crypto: Stream-encrypt in 1 MiB chunks (SECBKP02, per-file subkey)
        Crypto-->>Core: Opaque ciphertext (<uuid>.enc) + SHA-256 of the plaintext
    end
    Core->>Crypto: Encrypt manifest.json -> manifest.json.enc
    Core->>DB: Insert snapshot record & file hashes
    Core-->>Webview: Return BackupResult summary
    opt Cloud Sync Enabled
        User->>Webview: Click "Sync to Google Drive"
        Webview->>Core: invoke("sync_snapshot_to_cloud", { snapshotId })
        Core->>Cloud: Upload <uuid>.enc blobs (resumable for files > 5 MB), then manifest.json.enc last
        Core->>DB: Mark snapshot and files as cloud_synced
        Core-->>Webview: Sync complete
    end
```

### Restore Data Flow

Restoring a snapshot decrypts files into a target destination, verifying authenticity and cryptographic integrity at each step:

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Webview as UI (Webview)
    participant Restore as Rust Restore Engine
    participant Crypto as Crypto Engine
    participant Dest as Destination Filesystem

    User->>Webview: Select snapshot, destination folder & enter passphrase
    Webview->>Restore: invoke("restore_snapshot", { snapshotId, destination, passphrase })
    Restore->>Crypto: Derive key via Argon2id and decrypt manifest.json.enc (GHASH tag check)
    Restore->>Restore: Refuse plaintext-manifest downgrades of encrypted snapshots
    loop Each file in manifest
        Restore->>Restore: Validate relative path (no traversal, no absolute paths)
        Restore->>Crypto: Stream-decrypt <uuid>.enc (every chunk authenticated)
        Crypto-->>Restore: Plaintext into a temporary file
        Restore->>Restore: Compare SHA-256 with the manifest
        Restore->>Dest: Move the verified file into place (Skip / Keep Both / Overwrite)
    end
    Restore-->>Webview: Return RestoreResult (restored/skipped/failed counts)
```

---

## Security Model

### Cryptographic Scheme

Secure Backup employs standard, authenticated cryptographic algorithms without proprietary extensions:

| Primitive | Specification | Purpose | Parameters |
| :--- | :--- | :--- | :--- |
| **KDF** | Argon2id (v0x13) | Key derivation from passphrase | 19 MiB memory, 2 iterations, 1 lane, 16-byte random OS salt |
| **Cipher** | AES-256-GCM | Authenticated symmetric encryption | 256-bit key, 12-byte random OS nonce per file |
| **Integrity Tag** | GHASH (NIST SP 800-38D) | Ciphertext authenticity & tamper check | 16-byte authentication tag appended to ciphertext |
| **Digest** | SHA-256 | Pre-encryption file integrity | Streaming 64 KB memory-buffered hashing (`sha2`) |
| **RNG** | OS CSPRNG | Salt, nonce, and key generation | Operating system entropy via `rand::rngs::OsRng` |

#### File Payload Format (`SECBKP02`, streaming)

Backed-up files are encrypted in 1 MiB chunks, so memory use stays flat for files of any size:

```text
+----------------------+-------------------+-------------------+---------------------+------------------+
| Magic Header         | Argon2id Salt     | File Salt         | STREAM Nonce Prefix | Chunk Size       |
| 8 Bytes ("SECBKP02") | 16 Bytes (OS RNG) | 16 Bytes (OS RNG) | 7 Bytes (OS RNG)    | 4 Bytes (u32 LE) |
+----------------------+-------------------+-------------------+---------------------+------------------+
| Chunk 1: ciphertext + 16-byte tag | Chunk 2 | ... | Final chunk (flagged as last)                       |
+---------------------------------------------------------------------------------------------------------+
```

- Each file is encrypted under its own subkey, `SHA-256("SECBKP02 file key" || master key || file salt)`, so nonces can never repeat across files that share a snapshot key.
- Chunks use the STREAM construction (`aead::stream`, 32-bit big-endian counter plus a last-chunk flag in the nonce). Reordering, dropping, duplicating or truncating chunks makes authentication fail.
- The full header is authenticated as associated data on every chunk.
- Plaintext is written to a temporary file and moved into place only after every chunk authenticates **and** the SHA-256 digest matches the manifest.

#### Manifest / Legacy Container Format (`SECBKP01`)

Encrypted manifests (and file payloads written by versions before SECBKP02, which can still be restored) use a single-shot format:

```text
+----------------------+--------------------+--------------------+-------------------------------+
| Magic Header         | Salt               | Nonce              | Ciphertext + GHASH Tag        |
| 8 Bytes ("SECBKP01") | 16 Bytes (OS RNG)  | 12 Bytes (OS RNG)  | Variable Length (AES-256-GCM) |
+----------------------+--------------------+--------------------+-------------------------------+
```

If any bit of the header, salt, nonce, ciphertext, or authentication tag is modified, AES-256-GCM decryption fails immediately and no output file is written.

### Cloud Privacy & Metadata Exposure

To evaluate the privacy guarantees of cloud synchronization, the following table and diagram distinguish what Google Drive can observe versus what remains protected:

```mermaid
graph LR
    subgraph Visible ["Visible to Cloud Provider (Google Drive)"]
        V1["Account Email Address"]
        V2["Folder Structure: 'Secure Backup Vault' / <snapshot_id>"]
        V3["Opaque Archive Filenames (<uuid>.enc, manifest.json.enc)"]
        V4["Ciphertext File Sizes & Upload Timestamps"]
        V5["Total Number of Encrypted Files in Snapshot"]
    end

    subgraph Protected ["Protected by Client-Side Encryption"]
        P1["Plaintext File Contents"]
        P2["Original File Names & Folder Names"]
        P3["Internal Directory Hierarchy"]
        P4["SHA-256 Integrity Checksums (in encrypted manifest)"]
        P5["Master Passphrase & Derived Encryption Keys"]
    end
```

| Data Item | Transmitted State | Visibility to Cloud Provider |
| :--- | :--- | :--- |
| **File Contents** | Encrypted (`AES-256-GCM`) | **Protected**: Provider sees only encrypted bytes. |
| **Original File Names** | Encrypted inside `manifest.json.enc` | **Protected**: Cloud files are named `<uuid>.enc`. |
| **Directory Structure** | Encrypted inside `manifest.json.enc` | **Protected**: Cloud files are stored in a flat snapshot folder. |
| **File Sizes** | Ciphertext byte length | **Visible**: Ciphertext size reflects plaintext length plus 44-byte container overhead. |
| **Snapshot ID** | Plaintext folder name (e.g. `20261003_190000_<uuid>`) | **Visible**: Contains timestamp and random UUID. |
| **Account Email** | OAuth 2.0 user profile | **Visible**: User Google account email associated with tokens. |

### Security Considerations & Limitations

- **Passphrase Responsibility**: Passphrases are not escrowed, saved to disk, or sent across any network. If you lose your passphrase, encrypted backups cannot be recovered.
- **Local Host Security**: Secure Backup does not protect against malware, keyloggers, or unauthorized users with root/administrator access on the local host machine.
- **Local Data Permissions**: On Linux and macOS, application-owned Secure Backup directories are restricted to the current user (`700`) and files are restricted to the current user (`600`). Existing application data is hardened when accessed by the application. On Windows, POSIX permission modes do not apply, so Secure Backup leaves the existing Windows filesystem ACLs unchanged. These protections do not defend against users with root/administrator-level access.
- **File Size Leakage**: AES-GCM preserves the approximate size of the underlying data (ciphertext length equals plaintext length plus tag and container headers). Traffic analysis or size analysis may reveal clues about stored file types.
- **Local Token Storage**: Google Drive access and refresh tokens (and a custom OAuth client secret, if you set one) are kept in the operating system's credential store: Windows Credential Manager, macOS Keychain, or the Secret Service (GNOME Keyring / KWallet) on Linux. Tokens saved by older versions in the SQLite database are moved there on first use. If no credential store is available (for example a minimal Linux install without a keyring daemon), the tokens fall back to the local SQLite database (`~/.local/share/secure-backup/backup.db`), and Settings says so.
- **Unencrypted Backups Option**: The application supports taking local unencrypted backups when encryption is turned off. These snapshots have no metadata or content protection, and their integrity hashes are only as trustworthy as the storage they sit on. They are never uploaded to Google Drive automatically; a manual upload asks for confirmation first.
- **Downgrade Protection**: A snapshot that is known to be encrypted (from the local catalog or its ID format), or that is restored with a passphrase, is refused if its manifest has been replaced with a plaintext one.

For full disclosure and threat modeling, refer to [SECURITY.md](SECURITY.md).

---

## Local Database Schema

Secure Backup uses an embedded SQLite database (`backup.db`) located in the user local data directory (`~/.local/share/secure-backup/`). The schema manages snapshot metadata, file indexes, and cloud synchronization states:

```mermaid
erDiagram
    snapshots ||--o{ snapshot_files : "contains (CASCADE DELETE)"
    snapshots {
        text id PK "Snapshot identifier (timestamp_uuid)"
        text source_path "Original source folder path on disk"
        text source_name "Basename of source directory"
        text created_at "ISO-8601 creation timestamp"
        integer total_files "Total file count in snapshot"
        integer total_size_bytes "Aggregate uncompressed byte count"
        integer is_encrypted "Boolean flag (1=encrypted, 0=plaintext)"
        text encryption_algorithm "Algorithm description (e.g. AES-256-GCM)"
        text salt_hex "Hex-encoded 16-byte Argon2id salt"
        text status "Snapshot status (e.g. 'completed')"
        integer cloud_synced "Boolean flag for cloud upload status"
    }

    snapshot_files {
        integer id PK "Autoincrement primary key"
        text snapshot_id FK "References snapshots(id)"
        text relative_path "Relative path within source directory"
        integer size_bytes "Unencrypted file size in bytes"
        text sha256_hash "SHA-256 integrity digest hex"
        integer modified_timestamp "Source filesystem modified epoch"
        text stored_filename "Opaque disk filename (<uuid>.enc)"
        text cloud_file_id "Remote provider file ID"
        integer cloud_synced "Boolean flag for file upload status"
    }

    app_settings {
        text key PK "Configuration key identifier"
        text value "Configuration value string"
        text updated_at "ISO-8601 update timestamp"
    }
```

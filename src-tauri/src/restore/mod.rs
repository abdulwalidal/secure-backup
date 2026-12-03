use crate::cloud::gdrive::GoogleDriveProvider;
use crate::encryption::{
    decrypt_archive_payload_with_key, decrypt_stream_v2, derive_key, detect_format,
    extract_salt_from_archive, read_full, read_v2_header, PayloadFormat, StreamDigest, SALT_LEN,
};
use crate::hashing::hash_bytes;
use crate::models::{BackupManifest, FileMetadata, PassphraseVerificationResult};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(test)]
pub mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    #[default]
    Skip,
    Overwrite,
    Fail,
    /// Keep the existing file and restore alongside it as `name (restored N).ext`.
    Rename,
}

impl std::str::FromStr for ConflictPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "skip" => Ok(ConflictPolicy::Skip),
            "overwrite" => Ok(ConflictPolicy::Overwrite),
            "fail" | "cancel" => Ok(ConflictPolicy::Fail),
            "rename" | "keep_both" => Ok(ConflictPolicy::Rename),
            other => Err(format!(
                "Invalid conflict policy '{}'. Valid options: 'skip', 'overwrite', 'rename', 'fail'.",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreSource {
    Local,
    GoogleDrive,
}

impl std::str::FromStr for RestoreSource {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(RestoreSource::Local),
            "google_drive" | "googledrive" | "cloud" => Ok(RestoreSource::GoogleDrive),
            other => Err(format!(
                "Invalid restore source '{}'. Valid options: 'local', 'google_drive'.",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreFileItem {
    pub relative_path: String,
    pub status: String, // "restored", "skipped", "failed"
    pub size_bytes: u64,
    pub error: Option<String>,
    /// Full path the file was written to when the Rename policy chose a new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_as: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreResult {
    pub snapshot_id: String,
    pub destination_directory: String,
    pub source: RestoreSource,
    pub total_files: usize,
    pub files_restored: usize,
    pub files_skipped: usize,
    pub files_failed: usize,
    pub total_bytes_restored: u64,
    pub elapsed_millis: u128,
    pub items: Vec<RestoreFileItem>,
}

pub struct RestoreOptions<'a> {
    pub destination_dir: &'a Path,
    pub passphrase: Option<&'a str>,
    pub conflict_policy: ConflictPolicy,
}

/// Validates a relative file path against directory traversal attacks and resolves
/// it safely against the selected destination root directory.
///
/// Security rules enforced:
/// - Rejects null bytes
/// - Rejects Windows UNC network paths (`\\server\...`, `//server/...`)
/// - Rejects Windows drive prefix paths (`C:\...`, `D:...`)
/// - Rejects absolute POSIX paths (`/...`)
/// - Rejects relative parent traversal components (`..`)
/// - Rejects component colons (Windows alternate data streams / volume letters)
/// - Normalizes both forward and backslashes cross-platform
/// - Enforces that the canonical resolved path strictly resides inside the canonical destination root
/// - Rejects symlinks at destination
pub fn validate_and_resolve_destination(
    dest_root: &Path,
    rel_path: &str,
) -> Result<PathBuf, String> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() {
        return Err("Path is empty.".to_string());
    }

    if trimmed.contains('\0') {
        return Err("Path contains null byte.".to_string());
    }

    // Reject Windows UNC paths
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return Err(format!("Windows UNC path rejected: '{}'", trimmed));
    }

    // Reject Windows drive letters (e.g. C:\... or C:... or c:/...)
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(format!("Windows drive path rejected: '{}'", trimmed));
    }

    // Reject absolute paths
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(format!("Absolute path rejected: '{}'", trimmed));
    }

    // Normalize backslashes to forward slashes for cross-platform component validation
    let normalized = trimmed.replace('\\', "/");

    let mut safe_parts = Vec::new();
    for part in normalized.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(format!(
                "Path traversal component '..' detected in: '{}'",
                trimmed
            ));
        }
        if part.contains(':') {
            return Err(format!(
                "Path component contains illegal character ':': '{}'",
                part
            ));
        }
        safe_parts.push(part);
    }

    if safe_parts.is_empty() {
        return Err("Path resolves to empty root.".to_string());
    }

    // Canonicalize destination root
    let canonical_dest = dest_root.canonicalize().map_err(|e| {
        format!(
            "Destination directory {:?} does not exist or cannot be accessed: {}",
            dest_root, e
        )
    })?;

    if !canonical_dest.is_dir() {
        return Err(format!(
            "Destination path {:?} is not a directory.",
            dest_root
        ));
    }

    let mut target = canonical_dest.clone();
    for part in &safe_parts {
        target.push(part);
    }

    // Ensure the constructed target does not resolve outside canonical_dest
    // Check nearest existing ancestor
    let mut ancestor = target.clone();
    while !ancestor.exists() {
        if let Some(parent) = ancestor.parent() {
            ancestor = parent.to_path_buf();
        } else {
            break;
        }
    }

    if ancestor.exists() {
        let canonical_ancestor = ancestor
            .canonicalize()
            .map_err(|e| format!("Failed to canonicalize ancestor {:?}: {}", ancestor, e))?;

        if !canonical_ancestor.starts_with(&canonical_dest) {
            return Err(format!(
                "Path traversal violation: resolved path {:?} escapes destination {:?}",
                target, canonical_dest
            ));
        }
    }

    // Reject symlinks at destination
    if target.is_symlink() {
        return Err(format!(
            "Destination path {:?} is an existing symlink (rejected for security).",
            target
        ));
    }

    Ok(target)
}

/// Validates that an opaque stored filename matches the expected UUIDv4 format (`<UUIDv4>.enc`).
/// Rejects path traversal (`..`), path separators (`/`, `\`), Windows paths, and non-UUIDv4 names.
pub fn is_valid_opaque_stored_filename(name: &str) -> bool {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return false;
    }
    if let Some(stem) = name.strip_suffix(".enc") {
        if let Ok(u) = uuid::Uuid::parse_str(stem) {
            return u.get_version() == Some(uuid::Version::Random);
        }
    }
    false
}

/// A cached derived key wrapper that zeroizes sensitive cryptographic material upon drop or replacement.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CachedKey {
    pub salt: [u8; SALT_LEN],
    pub pw_hash: String,
    pub key: [u8; 32],
}

impl CachedKey {
    pub fn new(salt: [u8; SALT_LEN], pw_hash: String, key: [u8; 32]) -> Self {
        Self { salt, pw_hash, key }
    }
}

impl From<([u8; SALT_LEN], String, [u8; 32])> for CachedKey {
    fn from((salt, pw_hash, key): ([u8; SALT_LEN], String, [u8; 32])) -> Self {
        Self { salt, pw_hash, key }
    }
}

/// Outcome of restoring one file.
pub enum FileRestoreOutcome {
    Restored {
        bytes: u64,
        /// Set when the Rename policy wrote the file under a new name.
        renamed_to: Option<PathBuf>,
    },
    Skipped {
        reason: String,
    },
}

/// Picks `name (restored N).ext` next to `path`, for the first N that does not exist yet.
pub fn next_free_restore_path(path: &Path) -> Result<PathBuf, String> {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let ext = path.extension().map(|e| e.to_string_lossy().to_string());
    for n in 1..10_000 {
        let name = match &ext {
            Some(ext) => format!("{} (restored {}).{}", stem, n, ext),
            None => format!("{} (restored {})", stem, n),
        };
        let candidate = parent.join(name);
        if !candidate.exists() && !candidate.is_symlink() {
            return Ok(candidate);
        }
    }
    Err(format!("Could not find a free name to restore {:?}", path))
}

/// Applies the conflict policy. `Ok(None)` means the file should be skipped.
fn resolve_conflict(
    dest_path: &Path,
    conflict_policy: ConflictPolicy,
) -> Result<Option<(PathBuf, bool)>, String> {
    if !dest_path.exists() && !dest_path.is_symlink() {
        return Ok(Some((dest_path.to_path_buf(), false)));
    }
    match conflict_policy {
        ConflictPolicy::Skip => Ok(None),
        ConflictPolicy::Fail => Err(format!("Destination file already exists: {:?}", dest_path)),
        ConflictPolicy::Overwrite => {
            if dest_path.is_dir() {
                return Err(format!(
                    "A folder already exists where a file should be restored: {:?}",
                    dest_path
                ));
            }
            Ok(Some((dest_path.to_path_buf(), false)))
        }
        ConflictPolicy::Rename => Ok(Some((next_free_restore_path(dest_path)?, true))),
    }
}

/// Derives (or reuses) the Argon2id key for `salt`, zeroizing any previously cached key.
fn cached_master_key(
    cached_key: &mut Option<CachedKey>,
    passphrase: &str,
    salt: &[u8; SALT_LEN],
) -> Result<[u8; 32], String> {
    let pw_hash = hash_bytes(passphrase.as_bytes());
    if let Some(cached) = cached_key.as_ref() {
        if &cached.salt == salt && cached.pw_hash == pw_hash {
            return Ok(cached.key);
        }
    }
    cached_key.zeroize();
    let derived = derive_key(passphrase, salt)?;
    *cached_key = Some(CachedKey::new(*salt, pw_hash, derived));
    Ok(derived)
}

/// Decrypts (or copies) a stored payload from `reader` into `writer`, returning the plaintext
/// SHA-256 and length. Supports SECBKP02 (streaming), SECBKP01 (legacy) and plaintext.
fn decode_payload<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
    is_encrypted: bool,
    cached_key: &mut Option<CachedKey>,
    passphrase: Option<&str>,
) -> Result<StreamDigest, String> {
    use sha2::{Digest, Sha256};

    if !is_encrypted {
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("Failed to read backup payload: {}", e))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            writer
                .write_all(&buf[..n])
                .map_err(|e| format!("Failed to write restored file: {}", e))?;
            total += n as u64;
        }
        writer
            .flush()
            .map_err(|e| format!("Failed to write restored file: {}", e))?;
        return Ok(StreamDigest {
            sha256_hex: format!("{:x}", hasher.finalize()),
            plaintext_len: total,
        });
    }

    let pw = passphrase
        .ok_or_else(|| "Passphrase is required to decrypt snapshot files.".to_string())?;

    let mut magic = [0u8; 8];
    let n = read_full(&mut reader, &mut magic)
        .map_err(|e| format!("Failed to read backup payload: {}", e))?;
    let mut reader = std::io::Cursor::new(magic[..n].to_vec()).chain(reader);

    match detect_format(&magic[..n]) {
        PayloadFormat::V2 => {
            let header = read_v2_header(&mut reader)?;
            let key = cached_master_key(cached_key, pw, &header.argon_salt)?;
            decrypt_stream_v2(&mut reader, writer, &header, &key).inspect_err(|_| {
                cached_key.zeroize();
            })
        }
        PayloadFormat::V1 => {
            let mut buffer = Vec::new();
            reader
                .read_to_end(&mut buffer)
                .map_err(|e| format!("Failed to read backup payload: {}", e))?;
            let salt = extract_salt_from_archive(&buffer)?;
            let key = cached_master_key(cached_key, pw, &salt)?;
            let mut plaintext = match decrypt_archive_payload_with_key(&buffer, &key) {
                Ok(p) => p,
                Err(e) => {
                    cached_key.zeroize();
                    return Err(e);
                }
            };
            let digest = StreamDigest {
                sha256_hex: hash_bytes(&plaintext),
                plaintext_len: plaintext.len() as u64,
            };
            let res = writer
                .write_all(&plaintext)
                .and_then(|_| writer.flush())
                .map_err(|e| format!("Failed to write restored file: {}", e));
            plaintext.zeroize();
            res.map(|_| digest)
        }
        PayloadFormat::Unknown => {
            Err("Invalid file format: missing Secure Backup magic header.".to_string())
        }
    }
}

/// Restores one file from a payload stream according to the conflict policy, decrypting
/// and verifying its SHA-256 integrity hash.
///
/// CRITICAL: existing destination files are never touched until decryption (AES-GCM tags)
/// and the SHA-256 check have both succeeded: plaintext goes to a temporary file in the same
/// folder, which is renamed over the destination only after verification.
pub fn restore_single_from_reader<R: Read>(
    reader: R,
    file_meta: &FileMetadata,
    is_encrypted: bool,
    dest_path: &Path,
    conflict_policy: ConflictPolicy,
    cached_key: &mut Option<CachedKey>,
    passphrase: Option<&str>,
) -> Result<FileRestoreOutcome, String> {
    // 1. Conflict policy
    let (target, renamed) = match resolve_conflict(dest_path, conflict_policy)? {
        Some(t) => t,
        None => {
            return Ok(FileRestoreOutcome::Skipped {
                reason: "File already exists in destination".to_string(),
            })
        }
    };

    // Every manifest written by Secure Backup carries a hash; one without is not trusted.
    let expected_hash = file_meta.sha256_hash.trim();
    if expected_hash.is_empty() {
        return Err(format!(
            "Manifest entry for '{}' has no SHA-256 integrity hash; refusing to restore unverifiable data.",
            file_meta.relative_path
        ));
    }

    // 2. Decode into a temporary sibling file
    let parent = target
        .parent()
        .ok_or_else(|| format!("Invalid destination {:?}", target))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("Failed to create parent directory {:?}: {}", parent, e))?;
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let temp_dest = parent.join(format!(
        ".{}.sbtmp-{:08x}",
        file_name,
        rand::random::<u32>()
    ));

    let decode_res = (|| -> Result<StreamDigest, String> {
        let file = File::create(&temp_dest)
            .map_err(|e| format!("Failed to create temporary file {:?}: {}", temp_dest, e))?;
        let mut writer = BufWriter::new(file);
        decode_payload(reader, &mut writer, is_encrypted, cached_key, passphrase)
    })();

    let digest = match decode_res {
        Ok(d) => d,
        Err(e) => {
            let _ = fs::remove_file(&temp_dest);
            return Err(e);
        }
    };

    // 3. Verify SHA-256 of the decoded plaintext
    if !digest.sha256_hex.eq_ignore_ascii_case(expected_hash) {
        let _ = fs::remove_file(&temp_dest);
        return Err(format!(
            "SHA-256 integrity mismatch for '{}': expected {}, computed {}",
            file_meta.relative_path, file_meta.sha256_hash, digest.sha256_hex
        ));
    }

    // 4. Verified: move into place
    fs::rename(&temp_dest, &target).map_err(|e| {
        let _ = fs::remove_file(&temp_dest);
        format!("Failed to finalize restored file {:?}: {}", target, e)
    })?;

    Ok(FileRestoreOutcome::Restored {
        bytes: digest.plaintext_len,
        renamed_to: if renamed { Some(target) } else { None },
    })
}

/// In-memory convenience wrapper around [`restore_single_from_reader`].
pub fn restore_single_payload(
    file_bytes: &[u8],
    file_meta: &FileMetadata,
    is_encrypted: bool,
    dest_path: &Path,
    conflict_policy: ConflictPolicy,
    cached_key: &mut Option<CachedKey>,
    passphrase: Option<&str>,
) -> Result<FileRestoreOutcome, String> {
    restore_single_from_reader(
        file_bytes,
        file_meta,
        is_encrypted,
        dest_path,
        conflict_policy,
        cached_key,
        passphrase,
    )
}

/// Returns true for snapshot IDs in the format Secure Backup uses for encrypted snapshots
/// (`YYYYMMDD_HHMMSS_<UUIDv4>`), which never embed the source folder name.
pub fn looks_like_encrypted_snapshot_id(snapshot_id: &str) -> bool {
    snapshot_id.len() == 15 + 1 + 36
        && crate::cloud::gdrive::GoogleDriveProvider::parse_timestamp_from_snapshot_id(snapshot_id)
            .is_some()
        && uuid::Uuid::parse_str(&snapshot_id[16..])
            .map(|u| u.get_version() == Some(uuid::Version::Random))
            .unwrap_or(false)
}

/// Rejects manifests that claim "not encrypted" for a snapshot that is known to be
/// encrypted. Without this, anyone able to write to the vault or the cloud folder could
/// replace `manifest.json.enc` with a plaintext manifest and have arbitrary content restored.
pub fn check_manifest_downgrade(
    snapshot_id: &str,
    manifest: &BackupManifest,
    manifest_was_encrypted: bool,
    catalog_says_encrypted: bool,
    passphrase_supplied: bool,
) -> Result<(), String> {
    if manifest_was_encrypted || manifest.is_encrypted {
        return Ok(());
    }
    if catalog_says_encrypted
        || passphrase_supplied
        || looks_like_encrypted_snapshot_id(snapshot_id)
    {
        return Err(format!(
            "Snapshot '{}' is expected to be encrypted, but its manifest is plaintext and marked unencrypted. \
             The backup may have been tampered with; refusing to restore.",
            snapshot_id
        ));
    }
    Ok(())
}

fn catalog_says_encrypted(conn: Option<&Connection>, snapshot_id: &str) -> bool {
    conn.and_then(|c| {
        c.query_row(
            "SELECT is_encrypted FROM snapshots WHERE id = ?1",
            rusqlite::params![snapshot_id],
            |row| row.get::<_, i64>(0),
        )
        .ok()
    })
    .map(|v| v != 0)
    .unwrap_or(false)
}

/// Restores a snapshot from the local backup storage directory.
pub fn restore_local_snapshot(
    snapshot_id: &str,
    options: &RestoreOptions,
) -> Result<RestoreResult, String> {
    let start_time = Instant::now();
    crate::security::validate_snapshot_id(snapshot_id)?;
    let backups_base = crate::backup::get_backups_dir();
    let snapshot_dir = backups_base.join(snapshot_id);

    if !snapshot_dir.exists() {
        return Err(format!(
            "Local snapshot folder for '{}' not found at {:?}. If this was created on another machine, use Google Drive restore.",
            snapshot_id, snapshot_dir
        ));
    }

    let enc_manifest_path = snapshot_dir.join("manifest.json.enc");
    let manifest_path = snapshot_dir.join("manifest.json");

    let manifest_was_encrypted = enc_manifest_path.exists()
        || fs::read(&manifest_path)
            .map(|b| b.starts_with(crate::encryption::MAGIC_HEADER))
            .unwrap_or(false);
    let manifest: BackupManifest = if enc_manifest_path.exists() {
        let pw = options
            .passphrase
            .ok_or_else(|| "Passphrase required to decrypt backup manifest.".to_string())?;
        let enc_bytes = fs::read(&enc_manifest_path).map_err(|e| {
            format!(
                "Failed to read encrypted manifest {:?}: {}",
                enc_manifest_path, e
            )
        })?;
        let decrypted_bytes =
            crate::encryption::decrypt_archive_payload(&enc_bytes, pw).map_err(|_| {
                "Manifest decryption failed: invalid passphrase or corrupted data.".to_string()
            })?;
        serde_json::from_slice(&decrypted_bytes)
            .map_err(|e| format!("Failed to parse decrypted manifest JSON: {}", e))?
    } else if manifest_path.exists() {
        let raw_bytes = fs::read(&manifest_path)
            .map_err(|e| format!("Failed to read manifest {:?}: {}", manifest_path, e))?;
        if raw_bytes.starts_with(crate::encryption::MAGIC_HEADER) {
            let pw = options
                .passphrase
                .ok_or_else(|| "Passphrase required to decrypt backup manifest.".to_string())?;
            let decrypted_bytes = crate::encryption::decrypt_archive_payload(&raw_bytes, pw)
                .map_err(|_| {
                    "Manifest decryption failed: invalid passphrase or corrupted data.".to_string()
                })?;
            serde_json::from_slice(&decrypted_bytes)
                .map_err(|e| format!("Failed to parse decrypted manifest JSON: {}", e))?
        } else {
            serde_json::from_slice(&raw_bytes)
                .map_err(|e| format!("Failed to parse manifest JSON: {}", e))?
        }
    } else {
        return Err(format!(
            "Snapshot manifest not found at {:?}.",
            snapshot_dir
        ));
    };

    // Prevent manifest substitution attacks
    if manifest.id != snapshot_id {
        return Err(format!(
            "Manifest snapshot ID mismatch: expected '{}', found '{}'. Possible manifest substitution attack detected.",
            snapshot_id, manifest.id
        ));
    }

    let conn = crate::db::get_connection().ok();
    check_manifest_downgrade(
        snapshot_id,
        &manifest,
        manifest_was_encrypted,
        catalog_says_encrypted(conn.as_ref(), snapshot_id),
        options.passphrase.is_some(),
    )?;

    let mut files_restored = 0;
    let mut files_skipped = 0;
    let mut files_failed = 0;
    let mut total_bytes_restored = 0u64;
    let mut items = Vec::new();
    let mut cached_key: Option<CachedKey> = None;

    let data_dir = snapshot_dir.join("data");

    for file_meta in &manifest.files {
        // Validate target path
        let dest_path = match validate_and_resolve_destination(
            options.destination_dir,
            &file_meta.relative_path,
        ) {
            Ok(p) => p,
            Err(e) => {
                files_failed += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "failed".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(e),
                });
                continue;
            }
        };

        // Locate source file on disk
        let mut invalid_stored_filename_error = None;
        let mut src_file_path = None;

        if let Some(ref stored_name) = file_meta.stored_filename {
            if !is_valid_opaque_stored_filename(stored_name) {
                invalid_stored_filename_error = Some(format!(
                    "Invalid or malicious stored_filename in manifest: '{}'",
                    stored_name
                ));
            } else {
                let candidate = data_dir.join(stored_name);
                if candidate.exists() {
                    src_file_path = Some(candidate);
                }
            }
        }

        if let Some(err) = invalid_stored_filename_error {
            files_failed += 1;
            items.push(RestoreFileItem {
                restored_as: None,
                relative_path: file_meta.relative_path.clone(),
                status: "failed".to_string(),
                size_bytes: file_meta.size_bytes,
                error: Some(err),
            });
            continue;
        }

        // If not found via stored_filename (e.g. legacy backup), use legacy candidates
        let src_file_path = match src_file_path {
            Some(p) => Some(p),
            None => {
                let candidates = [
                    data_dir.join(format!("{}.enc", file_meta.relative_path)),
                    data_dir.join(&file_meta.relative_path),
                    snapshot_dir.join(format!("{}.enc", file_meta.relative_path)),
                    snapshot_dir.join(&file_meta.relative_path),
                ];
                candidates.into_iter().find(|p| p.exists())
            }
        };

        let src_path = match src_file_path {
            Some(p) => p,
            None => {
                files_failed += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "failed".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(format!(
                        "Source backup file missing on disk for '{}'",
                        file_meta.relative_path
                    )),
                });
                continue;
            }
        };

        let reader = match File::open(&src_path) {
            Ok(f) => BufReader::new(f),
            Err(e) => {
                files_failed += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "failed".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(format!("Failed to read source file {:?}: {}", src_path, e)),
                });
                continue;
            }
        };

        match restore_single_from_reader(
            reader,
            file_meta,
            manifest.is_encrypted,
            &dest_path,
            options.conflict_policy,
            &mut cached_key,
            options.passphrase,
        ) {
            Ok(FileRestoreOutcome::Restored { bytes, renamed_to }) => {
                files_restored += 1;
                total_bytes_restored += bytes;
                items.push(RestoreFileItem {
                    restored_as: renamed_to.map(|p| p.to_string_lossy().to_string()),
                    relative_path: file_meta.relative_path.clone(),
                    status: "restored".to_string(),
                    size_bytes: bytes,
                    error: None,
                });
            }
            Ok(FileRestoreOutcome::Skipped { reason }) => {
                files_skipped += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "skipped".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(reason),
                });
            }
            Err(err) => {
                files_failed += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "failed".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(err),
                });
            }
        }
    }

    cached_key.zeroize();

    Ok(RestoreResult {
        snapshot_id: snapshot_id.to_string(),
        destination_directory: options.destination_dir.to_string_lossy().to_string(),
        source: RestoreSource::Local,
        total_files: manifest.files.len(),
        files_restored,
        files_skipped,
        files_failed,
        total_bytes_restored,
        elapsed_millis: start_time.elapsed().as_millis(),
        items,
    })
}

/// Restores a snapshot directly from Google Drive cloud storage without storing
/// unencrypted intermediate files on disk.
pub fn restore_cloud_snapshot(
    conn: &Connection,
    snapshot_id: &str,
    options: &RestoreOptions,
) -> Result<RestoreResult, String> {
    let start_time = Instant::now();
    let access_token = GoogleDriveProvider::get_valid_access_token(conn)?;

    // 1. Locate "Secure Backup Vault" root folder
    let search_query =
        "name = 'Secure Backup Vault' and mimeType = 'application/vnd.google-apps.folder' and trashed = false";

    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| format!("HTTP client init failed: {}", e))?;

    let search_res = client
        .get("https://www.googleapis.com/drive/v3/files")
        .bearer_auth(&access_token)
        .query(&[("q", search_query), ("fields", "files(id, name)")])
        .send()
        .map_err(|e| format!("Google Drive vault search failed: {}", e))?;

    #[derive(Deserialize)]
    struct FileEntry {
        id: String,
    }
    #[derive(Deserialize)]
    struct FileList {
        files: Vec<FileEntry>,
    }

    let vault_id = if search_res.status().is_success() {
        let list: FileList = search_res
            .json()
            .map_err(|e| format!("Failed to parse vault search response: {}", e))?;
        list.files.first().map(|f| f.id.clone())
    } else {
        None
    }
    .ok_or_else(|| {
        "Google Drive 'Secure Backup Vault' not found. Please sync a backup first.".to_string()
    })?;

    // 2. Locate snapshot subfolder in vault
    let snapshot_folder_query = format!(
        "name = '{}' and mimeType = 'application/vnd.google-apps.folder' and '{}' in parents and trashed = false",
        snapshot_id.replace('\'', "\\'"),
        vault_id
    );

    let snap_search_res = client
        .get("https://www.googleapis.com/drive/v3/files")
        .bearer_auth(&access_token)
        .query(&[
            ("q", snapshot_folder_query.as_str()),
            ("fields", "files(id, name)"),
        ])
        .send()
        .map_err(|e| format!("Snapshot search in Google Drive failed: {}", e))?;

    let snapshot_folder_id = if snap_search_res.status().is_success() {
        let list: FileList = snap_search_res
            .json()
            .map_err(|e| format!("Failed to parse snapshot search response: {}", e))?;
        list.files.first().map(|f| f.id.clone())
    } else {
        None
    }
    .ok_or_else(|| {
        format!(
            "Snapshot folder '{}' not found in Google Drive vault.",
            snapshot_id
        )
    })?;

    // 3. List files inside snapshot folder
    let children = GoogleDriveProvider::list_children(&access_token, &snapshot_folder_id, None)?;

    // 4. Download manifest (check manifest.json.enc first, then manifest.json)
    let enc_manifest_file = children
        .iter()
        .find(|(_, name)| name == "manifest.json.enc");
    let plain_manifest_file = children.iter().find(|(_, name)| name == "manifest.json");

    let (manifest_file_id, is_enc_filename) = match (enc_manifest_file, plain_manifest_file) {
        (Some((id, _)), _) => (id, true),
        (None, Some((id, _))) => (id, false),
        (None, None) => {
            return Err(format!(
                "No manifest found in Google Drive snapshot '{}'.",
                snapshot_id
            ));
        }
    };

    let manifest_bytes = GoogleDriveProvider::download_file_bytes(&access_token, manifest_file_id)?;
    let manifest_was_encrypted =
        is_enc_filename || manifest_bytes.starts_with(crate::encryption::MAGIC_HEADER);

    let manifest: BackupManifest =
        if is_enc_filename || manifest_bytes.starts_with(crate::encryption::MAGIC_HEADER) {
            let pw = options.passphrase.ok_or_else(|| {
                "Passphrase required to decrypt remote backup manifest.".to_string()
            })?;
            let decrypted_bytes = crate::encryption::decrypt_archive_payload(&manifest_bytes, pw)
                .map_err(|_| {
                "Manifest decryption failed: invalid passphrase or corrupted data.".to_string()
            })?;
            serde_json::from_slice(&decrypted_bytes)
                .map_err(|e| format!("Failed to parse decrypted manifest JSON: {}", e))?
        } else {
            serde_json::from_slice(&manifest_bytes)
                .map_err(|e| format!("Failed to parse remote manifest.json: {}", e))?
        };

    // Prevent manifest substitution attacks
    if manifest.id != snapshot_id {
        return Err(format!(
            "Manifest snapshot ID mismatch: expected '{}', found '{}'. Possible manifest substitution attack detected.",
            snapshot_id, manifest.id
        ));
    }

    check_manifest_downgrade(
        snapshot_id,
        &manifest,
        manifest_was_encrypted,
        catalog_says_encrypted(Some(conn), snapshot_id),
        options.passphrase.is_some(),
    )?;

    let mut files_restored = 0;
    let mut files_skipped = 0;
    let mut files_failed = 0;
    let mut total_bytes_restored = 0u64;
    let mut items = Vec::new();
    let mut cached_key: Option<CachedKey> = None;

    for file_meta in &manifest.files {
        // Validate destination path
        let dest_path = match validate_and_resolve_destination(
            options.destination_dir,
            &file_meta.relative_path,
        ) {
            Ok(p) => p,
            Err(e) => {
                files_failed += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "failed".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(e),
                });
                continue;
            }
        };

        // Locate remote file object in Google Drive
        let remote_file_id = if let Some(ref stored_name) = file_meta.stored_filename {
            if !is_valid_opaque_stored_filename(stored_name) {
                files_failed += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "failed".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(format!(
                        "Invalid or malicious stored_filename in manifest: '{}'",
                        stored_name
                    )),
                });
                continue;
            }
            // Direct lookup by opaque stored_filename
            children
                .iter()
                .find(|(_, name)| name == stored_name)
                .map(|(id, _)| id.clone())
        } else {
            None
        };

        let remote_file_id = match remote_file_id {
            Some(id) => id,
            None => {
                // Clearly separated legacy fallback: match by candidate filenames
                let original_name = Path::new(&file_meta.relative_path)
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".to_string());

                let candidates = if manifest.is_encrypted {
                    vec![
                        format!("{}.enc", original_name),
                        format!("{}.enc", file_meta.relative_path),
                        original_name.clone(),
                    ]
                } else {
                    vec![original_name.clone(), file_meta.relative_path.clone()]
                };

                match children.iter().find(|(_, name)| candidates.contains(name)) {
                    Some((id, _)) => id.clone(),
                    None => {
                        files_failed += 1;
                        items.push(RestoreFileItem {
                            restored_as: None,
                            relative_path: file_meta.relative_path.clone(),
                            status: "failed".to_string(),
                            size_bytes: file_meta.size_bytes,
                            error: Some(format!(
                                "Remote file object missing in cloud snapshot for '{}'",
                                file_meta.relative_path
                            )),
                        });
                        continue;
                    }
                }
            }
        };

        // Download directly into memory
        let file_bytes =
            match GoogleDriveProvider::download_file_bytes(&access_token, &remote_file_id) {
                Ok(b) => b,
                Err(e) => {
                    files_failed += 1;
                    items.push(RestoreFileItem {
                        restored_as: None,
                        relative_path: file_meta.relative_path.clone(),
                        status: "failed".to_string(),
                        size_bytes: file_meta.size_bytes,
                        error: Some(format!("Failed to download file from Google Drive: {}", e)),
                    });
                    continue;
                }
            };

        // Decrypt, verify, and write
        match restore_single_payload(
            &file_bytes,
            file_meta,
            manifest.is_encrypted,
            &dest_path,
            options.conflict_policy,
            &mut cached_key,
            options.passphrase,
        ) {
            Ok(FileRestoreOutcome::Restored { bytes, renamed_to }) => {
                files_restored += 1;
                total_bytes_restored += bytes;
                items.push(RestoreFileItem {
                    restored_as: renamed_to.map(|p| p.to_string_lossy().to_string()),
                    relative_path: file_meta.relative_path.clone(),
                    status: "restored".to_string(),
                    size_bytes: bytes,
                    error: None,
                });
            }
            Ok(FileRestoreOutcome::Skipped { reason }) => {
                files_skipped += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "skipped".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(reason),
                });
            }
            Err(err) => {
                files_failed += 1;
                items.push(RestoreFileItem {
                    restored_as: None,
                    relative_path: file_meta.relative_path.clone(),
                    status: "failed".to_string(),
                    size_bytes: file_meta.size_bytes,
                    error: Some(err),
                });
            }
        }
    }

    cached_key.zeroize();

    Ok(RestoreResult {
        snapshot_id: snapshot_id.to_string(),
        destination_directory: options.destination_dir.to_string_lossy().to_string(),
        source: RestoreSource::GoogleDrive,
        total_files: manifest.files.len(),
        files_restored,
        files_skipped,
        files_failed,
        total_bytes_restored,
        elapsed_millis: start_time.elapsed().as_millis(),
        items,
    })
}

/// Tests unlocking an encrypted backup snapshot by verifying the passphrase against
/// the encrypted manifest (Argon2id key derivation and AES-256-GCM AEAD tag check)
/// and verifying the first encrypted file payload against its expected SHA-256 integrity hash.
/// Does not write or restore any files to disk.
pub fn verify_local_snapshot_passphrase(
    snapshot_id: &str,
    passphrase: &str,
) -> Result<PassphraseVerificationResult, String> {
    let trimmed_id = snapshot_id.trim();
    if trimmed_id.is_empty() {
        return Err("Snapshot ID is required.".to_string());
    }

    if trimmed_id.contains("..") || trimmed_id.contains('/') || trimmed_id.contains('\\') {
        return Err("Invalid snapshot ID format.".to_string());
    }

    if !trimmed_id
        .chars()
        .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    {
        return Err("Snapshot ID contains invalid characters.".to_string());
    }

    if passphrase.is_empty() {
        return Err("Passphrase cannot be empty.".to_string());
    }

    let backups_base = crate::backup::get_backups_dir();
    let snapshot_dir = backups_base.join(trimmed_id);

    if !snapshot_dir.exists() {
        return Err(format!(
            "Local snapshot folder for '{}' not found at {:?}.",
            trimmed_id, snapshot_dir
        ));
    }

    let enc_manifest_path = snapshot_dir.join("manifest.json.enc");
    let manifest_path = snapshot_dir.join("manifest.json");

    let manifest: BackupManifest = if enc_manifest_path.exists() {
        let enc_bytes = fs::read(&enc_manifest_path).map_err(|e| {
            format!(
                "Failed to read encrypted manifest {:?}: {}",
                enc_manifest_path, e
            )
        })?;
        let decrypted_bytes = crate::encryption::decrypt_archive_payload(&enc_bytes, passphrase)
            .map_err(|_| {
                "Authentication failed: incorrect passphrase or corrupted data.".to_string()
            })?;
        serde_json::from_slice(&decrypted_bytes)
            .map_err(|e| format!("Failed to parse decrypted manifest JSON: {}", e))?
    } else if manifest_path.exists() {
        let raw_bytes = fs::read(&manifest_path)
            .map_err(|e| format!("Failed to read manifest {:?}: {}", manifest_path, e))?;
        if raw_bytes.starts_with(crate::encryption::MAGIC_HEADER) {
            let decrypted_bytes = crate::encryption::decrypt_archive_payload(
                &raw_bytes, passphrase,
            )
            .map_err(|_| {
                "Authentication failed: incorrect passphrase or corrupted data.".to_string()
            })?;
            serde_json::from_slice(&decrypted_bytes)
                .map_err(|e| format!("Failed to parse decrypted manifest JSON: {}", e))?
        } else {
            let parsed: BackupManifest = serde_json::from_slice(&raw_bytes)
                .map_err(|e| format!("Failed to parse manifest JSON: {}", e))?;
            if !parsed.is_encrypted {
                return Err(
                    "Snapshot is not encrypted; passphrase verification is not applicable."
                        .to_string(),
                );
            }
            parsed
        }
    } else {
        return Err(format!(
            "Snapshot manifest not found at {:?}.",
            snapshot_dir
        ));
    };

    if manifest.id != trimmed_id {
        return Err(format!(
            "Manifest snapshot ID mismatch: expected '{}', found '{}'. Possible manifest substitution attack detected.",
            trimmed_id, manifest.id
        ));
    }

    let mut verified_file = None;
    let mut sha256_matched = false;

    // Test decrypt the first available file to confirm end-to-end file decryption and SHA-256 match
    let data_dir = snapshot_dir.join("data");
    for file_meta in &manifest.files {
        let mut file_path = None;
        if let Some(ref stored_name) = file_meta.stored_filename {
            if is_valid_opaque_stored_filename(stored_name) {
                let candidate = data_dir.join(stored_name);
                if candidate.exists() {
                    file_path = Some(candidate);
                }
            }
        }

        if file_path.is_none() {
            let candidates = [
                data_dir.join(format!("{}.enc", file_meta.relative_path)),
                data_dir.join(&file_meta.relative_path),
                snapshot_dir.join(format!("{}.enc", file_meta.relative_path)),
                snapshot_dir.join(&file_meta.relative_path),
            ];
            for candidate in candidates {
                if candidate.exists() {
                    file_path = Some(candidate);
                    break;
                }
            }
        }

        if let Some(path) = file_path {
            let Ok(mut file) = File::open(&path) else {
                continue;
            };
            let mut magic = [0u8; 8];
            let n = read_full(&mut file, &mut magic).unwrap_or(0);
            if detect_format(&magic[..n]) == PayloadFormat::Unknown {
                continue;
            }
            let reader = BufReader::new(std::io::Cursor::new(magic[..n].to_vec()).chain(file));
            let mut cached_key = None;
            // Decrypt to nowhere: this only proves the passphrase and payload integrity.
            let digest = decode_payload(
                reader,
                &mut std::io::sink(),
                true,
                &mut cached_key,
                Some(passphrase),
            )
            .map_err(|_| {
                "Archive file decryption failed: invalid passphrase or corrupted payload."
                    .to_string()
            });
            cached_key.zeroize();
            let digest = digest?;

            if !file_meta.sha256_hash.trim().is_empty() {
                if !digest
                    .sha256_hex
                    .eq_ignore_ascii_case(file_meta.sha256_hash.trim())
                {
                    return Err(format!(
                        "SHA-256 integrity mismatch on '{}': expected {}, computed {}",
                        file_meta.relative_path, file_meta.sha256_hash, digest.sha256_hex
                    ));
                }
                sha256_matched = true;
            }
            verified_file = Some(file_meta.relative_path.clone());
            break;
        }
    }

    let message = if sha256_matched {
        "Passphrase verified successfully (SHA-256 integrity match).".to_string()
    } else {
        "Passphrase verified successfully (AES-256-GCM AEAD tag matched).".to_string()
    };

    Ok(PassphraseVerificationResult {
        success: true,
        snapshot_id: manifest.id,
        source_name: manifest.source_name,
        total_files: manifest.total_files,
        total_size_bytes: manifest.total_size_bytes,
        verified_file,
        sha256_matched,
        message,
    })
}

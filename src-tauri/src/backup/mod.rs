use crate::encryption::{derive_key, encrypt_stream_v2, generate_salt, DEFAULT_CHUNK_SIZE};
use crate::hashing::hash_file;
use crate::models::{
    BackupManifest, BackupProgress, BackupResult, FileMetadata, ScanOptions, SkippedEntry,
};
use chrono::Utc;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;
use zeroize::Zeroize;

/// Default directory names pruned by the scanner to eliminate heavy build and cache bloat.
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".cache",
    ".venv",
    "__pycache__",
];

/// Default file names skipped by the scanner (OS-generated metadata files).
pub const DEFAULT_EXCLUDED_FILES: &[&str] = &[".DS_Store", "Thumbs.db"];

/// Base directory for local backups: ~/.local/share/secure-backup/backups
pub fn get_backups_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("SECURE_BACKUP_DIR") {
        return PathBuf::from(dir);
    }

    #[cfg(test)]
    {
        let test_dir = std::env::temp_dir()
            .join("secure_backup_test_vault")
            .join("backups");
        let _ = fs::create_dir_all(&test_dir);
        test_dir
    }

    #[cfg(not(test))]
    {
        dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("secure-backup")
            .join("backups")
    }
}

/// Decides which entries the scanner skips: built-in bloat directories plus user patterns.
///
/// User patterns are globs (`*.log`, `build`, `docs/**/*.pdf`). A pattern without `/` is
/// matched against each entry's name at any depth; a pattern with `/` is matched against the
/// path relative to the backup source. A trailing `/` is ignored.
pub struct ExclusionFilter {
    exclude_common: bool,
    name_globs: GlobSet,
    path_globs: GlobSet,
}

impl ExclusionFilter {
    pub fn is_excluded(&self, rel_path: &Path, name: &str, is_dir: bool) -> bool {
        if self.exclude_common {
            if is_dir && DEFAULT_EXCLUDED_DIRS.contains(&name) {
                return true;
            }
            if !is_dir && DEFAULT_EXCLUDED_FILES.contains(&name) {
                return true;
            }
        }
        if self.name_globs.is_match(name) {
            return true;
        }
        if !self.path_globs.is_empty() {
            let rel = rel_path.to_string_lossy().replace('\\', "/");
            if self.path_globs.is_match(rel.as_str()) {
                return true;
            }
        }
        false
    }
}

pub fn build_exclusion_filter(options: Option<&ScanOptions>) -> Result<ExclusionFilter, String> {
    let exclude_common = options.map(|o| o.exclude_common).unwrap_or(false);
    let mut names = GlobSetBuilder::new();
    let mut paths = GlobSetBuilder::new();

    for raw in options
        .map(|o| o.custom_exclusions.as_slice())
        .unwrap_or(&[])
    {
        let pattern = raw.trim().trim_end_matches(['/', '\\']);
        if pattern.is_empty() {
            continue;
        }
        let pattern = pattern.replace('\\', "/");
        let glob = GlobBuilder::new(&pattern)
            .literal_separator(true)
            .build()
            .map_err(|e| format!("Invalid exclusion pattern '{}': {}", raw, e))?;
        if pattern.contains('/') {
            paths.add(glob);
        } else {
            names.add(glob);
        }
    }

    Ok(ExclusionFilter {
        exclude_common,
        name_globs: names
            .build()
            .map_err(|e| format!("Invalid exclusion patterns: {}", e))?,
        path_globs: paths
            .build()
            .map_err(|e| format!("Invalid exclusion patterns: {}", e))?,
    })
}

/// Application-owned directories that must never be backed up into themselves
/// (the backup vault and the folder holding the SQLite catalog / OAuth tokens).
fn app_owned_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let backups = get_backups_dir();
    if let Ok(c) = backups.canonicalize() {
        roots.push(c);
    }
    if let Ok(db) = crate::db::get_db_path() {
        if let Some(parent) = db.parent() {
            if let Ok(c) = parent.canonicalize() {
                roots.push(c);
            }
        }
    }
    roots
}

/// Everything the scanner found: the files to back up and anything it had to leave out.
pub struct ScanOutcome {
    pub files: Vec<FileMetadata>,
    pub skipped: Vec<SkippedEntry>,
}

/// Walks `source`, applying exclusions. Unreadable entries are reported in `skipped`
/// instead of aborting the whole scan. When `compute_hashes` is false, `sha256_hash` is left
/// empty (the backup engine hashes while it writes, which also avoids a scan/write race).
pub fn scan_entries<P: AsRef<Path>>(
    source: P,
    options: Option<&ScanOptions>,
    compute_hashes: bool,
) -> Result<ScanOutcome, String> {
    let source_path = source.as_ref();
    let filter = build_exclusion_filter(options)?;
    let canonical_source = source_path
        .canonicalize()
        .map_err(|e| format!("Cannot access source directory {:?}: {}", source_path, e))?;
    let owned_roots: Vec<PathBuf> = app_owned_roots()
        .into_iter()
        // Only relevant when the vault lives *inside* the source (e.g. backing up $HOME).
        .filter(|root| root.starts_with(&canonical_source) && root != &canonical_source)
        .collect();

    let mut files = Vec::new();
    let mut skipped = Vec::new();

    let walker = WalkDir::new(source_path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.path() == source_path {
                return true;
            }
            let rel = entry
                .path()
                .strip_prefix(source_path)
                .unwrap_or(entry.path());
            if !owned_roots.is_empty() {
                let abs = canonical_source.join(rel);
                if owned_roots.iter().any(|root| abs.starts_with(root)) {
                    return false;
                }
            }
            let name = entry.file_name().to_string_lossy();
            !filter.is_excluded(rel, &name, entry.file_type().is_dir())
        });

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                let path = err
                    .path()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_default();
                skipped.push(SkippedEntry {
                    path,
                    reason: err.to_string(),
                });
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }

        let abs_path = entry.path().to_path_buf();
        let rel_path = match abs_path.strip_prefix(source_path) {
            Ok(p) => p.to_string_lossy().replace('\\', "/"),
            Err(_) => entry.file_name().to_string_lossy().to_string(),
        };

        let metadata = match entry.metadata() {
            Ok(m) => m,
            Err(e) => {
                skipped.push(SkippedEntry {
                    path: rel_path,
                    reason: e.to_string(),
                });
                continue;
            }
        };
        let modified_timestamp = metadata
            .modified()
            .unwrap_or_else(|_| SystemTime::now())
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let sha256_hash = if compute_hashes {
            match hash_file(&abs_path) {
                Ok(h) => h,
                Err(e) => {
                    skipped.push(SkippedEntry {
                        path: rel_path,
                        reason: e.to_string(),
                    });
                    continue;
                }
            }
        } else {
            String::new()
        };

        files.push(FileMetadata {
            relative_path: rel_path,
            absolute_path: abs_path.to_string_lossy().to_string(),
            size_bytes: metadata.len(),
            sha256_hash,
            modified_timestamp,
            stored_filename: None,
        });
    }

    Ok(ScanOutcome { files, skipped })
}

/// Recursively scans a source directory with configurable exclusion options, hashing every
/// file. Unreadable files are left out (see `scan_entries` for the skipped list).
pub fn scan_directory_with_options<P: AsRef<Path>>(
    source: P,
    options: Option<&ScanOptions>,
) -> io::Result<Vec<FileMetadata>> {
    scan_entries(source, options, true)
        .map(|o| o.files)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// Recursively scans a source directory, computing file metadata and SHA-256 hashes.
pub fn scan_directory<P: AsRef<Path>>(source: P) -> io::Result<Vec<FileMetadata>> {
    scan_directory_with_options(source, None)
}

/// Turns a folder name into a safe snapshot-ID fragment (ASCII letters, digits, `-`, `_`).
pub fn sanitize_id_fragment(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if cleaned.trim_matches('_').is_empty() {
        "backup".to_string()
    } else {
        cleaned
    }
}

/// Copies `src` to `dest`, hashing the bytes actually written.
fn copy_and_hash(src: &Path, dest: &Path) -> io::Result<(String, u64)> {
    let mut reader = BufReader::new(File::open(src)?);
    let mut writer = BufWriter::new(File::create(dest)?);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        total += n as u64;
    }
    writer.flush()?;
    Ok((format!("{:x}", hasher.finalize()), total))
}

/// Creates a structured local backup for the given source directory.
/// If a passphrase is provided, all files are encrypted using AES-256-GCM with Argon2id.
pub fn create_local_backup<P: AsRef<Path>>(
    source: P,
    passphrase: Option<&str>,
) -> io::Result<BackupResult> {
    create_local_backup_with_options(source, passphrase, None)
}

/// Creates a structured local backup for the given source directory with custom scan options.
pub fn create_local_backup_with_options<P: AsRef<Path>>(
    source: P,
    passphrase: Option<&str>,
    scan_options: Option<&ScanOptions>,
) -> io::Result<BackupResult> {
    create_local_backup_with_progress(source, passphrase, scan_options, &|_| {})
}

/// Like [`create_local_backup_with_options`], calling `progress` after every file
/// (read or skipped) so the UI can show how far the backup has got.
pub fn create_local_backup_with_progress<P: AsRef<Path>>(
    source: P,
    passphrase: Option<&str>,
    scan_options: Option<&ScanOptions>,
    progress: &dyn Fn(BackupProgress),
) -> io::Result<BackupResult> {
    let start_time = Instant::now();
    let source_path = source.as_ref();

    if !source_path.exists() || !source_path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Source directory does not exist or is not a directory.",
        ));
    }

    // A passphrase that is present but blank is a mistake, never a request for plaintext.
    if let Some(pw) = passphrase {
        if pw.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Passphrase cannot be blank. Enter a passphrase or turn encryption off.",
            ));
        }
    }
    let is_encrypted = passphrase.is_some();

    if let Ok(canonical_source) = source_path.canonicalize() {
        if app_owned_roots()
            .iter()
            .any(|root| canonical_source.starts_with(root))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Cannot back up Secure Backup's own vault or data folder.",
            ));
        }
    }

    let source_name = source_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "backup".to_string());

    // 1. Scan (hashing happens while writing, below)
    let scan = scan_entries(source_path, scan_options, false)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let mut scan = scan;

    // 2. Prepare a fresh, uniquely named snapshot folder
    let short_id = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let backup_id = if is_encrypted {
        format!(
            "{}_{}",
            Utc::now().format("%Y%m%d_%H%M%S"),
            uuid::Uuid::new_v4()
        )
    } else {
        format!(
            "{}_{}_{}",
            Utc::now().format("%Y%m%d_%H%M%S"),
            sanitize_id_fragment(&source_name),
            short_id
        )
    };
    let backups_base = get_backups_dir();
    fs::create_dir_all(&backups_base)?;
    crate::security::protect_directory(&backups_base)?;

    let snapshot_dir = backups_base.join(&backup_id);
    fs::create_dir(&snapshot_dir)?; // fails if it already exists: never merge snapshots
    let result = write_snapshot(
        &snapshot_dir,
        &backup_id,
        source_path,
        source_name,
        passphrase,
        &mut scan,
        progress,
    );

    let manifest = match result {
        Ok(m) => m,
        Err(e) => {
            let _ = fs::remove_dir_all(&snapshot_dir);
            return Err(e);
        }
    };

    Ok(BackupResult {
        backup_id,
        manifest,
        target_directory: snapshot_dir.to_string_lossy().to_string(),
        is_encrypted,
        elapsed_millis: start_time.elapsed().as_millis(),
        skipped: scan.skipped,
    })
}

/// Writes data files, manifest and catalog entry into an already-created snapshot folder.
/// On error the caller removes the folder, so no half-written snapshot is left behind.
fn write_snapshot(
    snapshot_dir: &Path,
    backup_id: &str,
    source_path: &Path,
    source_name: String,
    passphrase: Option<&str>,
    scan: &mut ScanOutcome,
    progress: &dyn Fn(BackupProgress),
) -> io::Result<BackupManifest> {
    let ScanOutcome { files, skipped } = scan;
    let is_encrypted = passphrase.is_some();
    let mut state = BackupProgress {
        files_done: 0,
        files_total: files.len(),
        bytes_done: 0,
        bytes_total: files.iter().map(|f| f.size_bytes).sum(),
    };
    progress(state);
    let mut advance = |bytes: u64| {
        state.files_done += 1;
        state.bytes_done += bytes;
        progress(state);
    };
    let snapshot_data_dir = snapshot_dir.join("data");
    fs::create_dir_all(&snapshot_data_dir)?;
    crate::security::protect_directory(snapshot_dir)?;
    crate::security::protect_directory(&snapshot_data_dir)?;

    let mut salt_hex = None;
    let mut encryption_algorithm = None;
    let mut kept: Vec<FileMetadata> = Vec::with_capacity(files.len());

    if let Some(pw) = passphrase {
        let salt = generate_salt();
        let mut key =
            derive_key(pw, &salt).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        salt_hex = Some(hex::encode(salt));
        encryption_algorithm = Some("AES-256-GCM / Argon2id".to_string());

        // 3. Encrypt each file into an opaque <UUIDv4>.enc file (SECBKP02 streaming format)
        let encrypt_res: io::Result<()> = (|| {
            for mut file_meta in files.drain(..) {
                let source_file = match File::open(&file_meta.absolute_path) {
                    Ok(f) => f,
                    Err(e) => {
                        skipped.push(SkippedEntry {
                            path: file_meta.relative_path.clone(),
                            reason: e.to_string(),
                        });
                        advance(file_meta.size_bytes);
                        continue;
                    }
                };
                let stored_name = format!("{}.enc", uuid::Uuid::new_v4());
                let dest_path = snapshot_data_dir.join(&stored_name);
                let mut reader = BufReader::new(source_file);
                let mut writer = BufWriter::new(File::create(&dest_path)?);
                let digest =
                    encrypt_stream_v2(&mut reader, &mut writer, &key, &salt, DEFAULT_CHUNK_SIZE)
                        .map_err(io::Error::other)?;
                drop(writer);
                crate::security::protect_file(&dest_path)?;
                file_meta.stored_filename = Some(stored_name);
                file_meta.sha256_hash = digest.sha256_hex;
                file_meta.size_bytes = digest.plaintext_len;
                advance(file_meta.size_bytes);
                kept.push(file_meta);
            }
            Ok(())
        })();

        key.zeroize();
        encrypt_res?;
    } else {
        // Plaintext copy, preserving the folder structure
        for mut file_meta in files.drain(..) {
            let dest_path = snapshot_data_dir.join(&file_meta.relative_path);
            if let Some(parent) = dest_path.parent() {
                fs::create_dir_all(parent)?;
                crate::security::protect_directory(parent)?;
            }
            if let Err(e) = File::open(&file_meta.absolute_path) {
                skipped.push(SkippedEntry {
                    path: file_meta.relative_path.clone(),
                    reason: e.to_string(),
                });
                advance(file_meta.size_bytes);
                continue;
            }
            let (hash, len) = copy_and_hash(Path::new(&file_meta.absolute_path), &dest_path)?;
            crate::security::protect_file(&dest_path)?;
            file_meta.sha256_hash = hash;
            file_meta.size_bytes = len;
            advance(len);
            kept.push(file_meta);
        }
    }

    let total_size_bytes: u64 = kept.iter().map(|f| f.size_bytes).sum();

    // 4. Construct and save the BackupManifest
    let manifest = BackupManifest {
        id: backup_id.to_string(),
        source_path: source_path.to_string_lossy().to_string(),
        source_name,
        created_at: Utc::now(),
        total_files: kept.len(),
        total_size_bytes,
        is_encrypted,
        encryption_algorithm,
        salt_hex,
        files: kept,
        manifest_version: if is_encrypted { Some(3) } else { Some(2) },
    };

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    if let Some(pw) = passphrase {
        let enc_manifest_bytes = crate::encryption::encrypt_archive_payload_with_passphrase(
            manifest_json.as_bytes(),
            pw,
        )
        .map_err(io::Error::other)?;
        let enc_manifest_path = snapshot_dir.join("manifest.json.enc");
        let mut enc_manifest_file = File::create(&enc_manifest_path)?;
        enc_manifest_file.write_all(&enc_manifest_bytes)?;
        crate::security::protect_file(&enc_manifest_path)?;
    } else {
        let manifest_path = snapshot_dir.join("manifest.json");
        let mut manifest_file = File::create(&manifest_path)?;
        manifest_file.write_all(manifest_json.as_bytes())?;
        crate::security::protect_file(&manifest_path)?;
    }

    // 5. Persist snapshot records in the local SQLite catalog. A snapshot the catalog does not
    //    know about cannot be synced or restored from history, so this is not optional.
    let mut conn = crate::db::get_connection().map_err(io::Error::other)?;
    crate::db::insert_snapshot(&mut conn, &manifest, "completed").map_err(io::Error::other)?;

    Ok(manifest)
}

/// Reads all saved backup manifests from the local backup directory or SQLite catalog.
pub fn list_local_backups() -> io::Result<Vec<BackupManifest>> {
    let backups_base = get_backups_dir();
    if !backups_base.exists() {
        return Ok(Vec::new());
    }

    let mut manifests = Vec::new();
    let conn = crate::db::get_connection().ok();

    for entry in fs::read_dir(backups_base)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            let manifest_path = entry.path().join("manifest.json");
            let enc_manifest_path = entry.path().join("manifest.json.enc");
            let folder_id = entry.file_name().to_string_lossy().to_string();

            // 1. Check for legacy / unencrypted plaintext manifest.json
            if manifest_path.exists() {
                if let Ok(content) = fs::read_to_string(&manifest_path) {
                    if let Ok(manifest) = serde_json::from_str::<BackupManifest>(&content) {
                        manifests.push(manifest);
                        continue;
                    }
                }
            }

            // 2. Check for encrypted manifest.json.enc
            if enc_manifest_path.exists() {
                if let Some(ref c) = conn {
                    if let Ok(manifest) = get_manifest_from_db(c, &folder_id) {
                        manifests.push(manifest);
                        continue;
                    }
                }

                manifests.push(BackupManifest {
                    id: folder_id,
                    source_path: String::new(),
                    source_name: "Encrypted Backup".to_string(),
                    created_at: Utc::now(),
                    total_files: 0,
                    total_size_bytes: 0,
                    is_encrypted: true,
                    encryption_algorithm: Some("AES-256-GCM / Argon2id".to_string()),
                    salt_hex: None,
                    files: Vec::new(),
                    manifest_version: Some(2),
                });
            }
        }
    }

    manifests.sort_by_key(|a| std::cmp::Reverse(a.created_at));
    Ok(manifests)
}

fn get_manifest_from_db(
    conn: &rusqlite::Connection,
    snapshot_id: &str,
) -> Result<BackupManifest, String> {
    let mut stmt = conn
        .prepare(
            r#"
            SELECT
                id, source_path, source_name, created_at,
                total_files, total_size_bytes, is_encrypted,
                encryption_algorithm, salt_hex
            FROM snapshots
            WHERE id = ?1
            "#,
        )
        .map_err(|e| e.to_string())?;

    let manifest = stmt
        .query_row(rusqlite::params![snapshot_id], |row| {
            let is_encrypted_int: i64 = row.get(6)?;
            let created_at_str: String = row.get(3)?;
            let created_at = chrono::DateTime::parse_from_rfc3339(&created_at_str)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());

            Ok(BackupManifest {
                id: row.get(0)?,
                source_path: row.get(1)?,
                source_name: row.get(2)?,
                created_at,
                total_files: row.get::<_, i64>(4)? as usize,
                total_size_bytes: row.get::<_, i64>(5)? as u64,
                is_encrypted: is_encrypted_int != 0,
                encryption_algorithm: row.get(7)?,
                salt_hex: row.get(8)?,
                files: Vec::new(),
                manifest_version: if is_encrypted_int != 0 {
                    Some(2)
                } else {
                    Some(1)
                },
            })
        })
        .map_err(|e| e.to_string())?;

    let file_records = crate::db::get_snapshot_files(conn, snapshot_id)?;
    let files = file_records
        .into_iter()
        .map(|f| FileMetadata {
            relative_path: f.relative_path,
            absolute_path: String::new(),
            size_bytes: f.size_bytes,
            sha256_hash: f.sha256_hash,
            modified_timestamp: f.modified_timestamp,
            stored_filename: Some(f.stored_filename),
        })
        .collect();

    Ok(BackupManifest { files, ..manifest })
}

/// Safely deletes a local backup snapshot:
/// 1. Validates the backup ID against path traversal patterns.
/// 2. Deletes the snapshot directory from disk (~/.local/share/secure-backup/backups/<backup_id>).
/// 3. Cascades deletion in SQLite to remove snapshots and snapshot_files records.
pub fn delete_local_backup(backup_id: &str) -> io::Result<bool> {
    crate::security::validate_snapshot_id(backup_id)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    let backups_base = get_backups_dir();
    let snapshot_dir = backups_base.join(backup_id);

    let existed_on_disk = snapshot_dir.exists() && snapshot_dir.is_dir();
    if existed_on_disk {
        fs::remove_dir_all(&snapshot_dir)?;
    }

    let mut deleted_from_db = false;
    if let Ok(conn) = crate::db::get_connection() {
        if let Ok(did_del) = crate::db::delete_snapshot(&conn, backup_id) {
            deleted_from_db = did_del;
        }
    }

    if !existed_on_disk && !deleted_from_db {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "Snapshot '{}' was not found on disk or in the database.",
                backup_id
            ),
        ));
    }

    Ok(true)
}

#[cfg(test)]
mod tests;

/// Calculates the total disk space used by local backup archives.
pub fn get_backups_size() -> io::Result<u64> {
    let backups_dir = get_backups_dir();

    if !backups_dir.exists() {
        return Ok(0);
    }

    let mut total_size = 0u64;

    for entry in WalkDir::new(&backups_dir)
        .follow_links(false)
        .into_iter()
        .filter_map(|entry| entry.ok())
    {
        if entry.file_type().is_file() {
            total_size += entry.metadata()?.len();
        }
    }

    Ok(total_size)
}

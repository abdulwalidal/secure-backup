//! Settings storage that keeps secrets out of the SQLite database.
//!
//! The functions here have the same signatures as `crate::db::{get,set,delete}_setting`.
//! Ordinary settings go to SQLite unchanged. Secret keys (Google access/refresh tokens and
//! a custom OAuth client secret) go to the operating system's credential store:
//! Windows Credential Manager, macOS Keychain, or the Secret Service (GNOME Keyring /
//! KWallet) on Linux.
//!
//! - **Migration:** a secret still found in SQLite from an older version is moved into the
//!   credential store the first time it is read, and the plaintext row is deleted.
//! - **Fallback:** if the system has no usable credential store (for example a minimal Linux
//!   install without a keyring daemon), the secret stays in SQLite so the app keeps working,
//!   and [`storage_kind`] reports `Database` so the UI can say so.
//! - **Namespacing:** entries are keyed by a random per-database install ID, so two
//!   installations (or test databases) never share credentials.

use rusqlite::Connection;

#[cfg(not(test))]
const KEYCHAIN_SERVICE: &str = "secure-backup";
const INSTALL_ID_KEY: &str = "install_id";
const STORAGE_KIND_KEY: &str = "secret_storage";

/// Setting keys whose values are secrets.
pub const SECRET_KEYS: &[&str] = &[
    crate::cloud::gdrive::GDRIVE_SETTING_ACCESS_TOKEN,
    crate::cloud::gdrive::GDRIVE_SETTING_REFRESH_TOKEN,
    crate::cloud::gdrive::GDRIVE_SETTING_CLIENT_SECRET,
];

fn is_secret(key: &str) -> bool {
    SECRET_KEYS.contains(&key)
}

/// Where secrets are currently kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageKind {
    Keychain,
    Database,
}

/// A place secrets can be stored. `Ok(None)` from `get` means "no such entry".
pub trait SecretBackend: Send + Sync {
    fn get(&self, account: &str) -> Result<Option<String>, String>;
    fn set(&self, account: &str, value: &str) -> Result<(), String>;
    fn delete(&self, account: &str) -> Result<(), String>;
}

/// The operating system's credential store.
#[cfg(not(test))]
struct Keychain;

#[cfg(not(test))]
impl SecretBackend for Keychain {
    fn get(&self, account: &str) -> Result<Option<String>, String> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn set(&self, account: &str, value: &str) -> Result<(), String> {
        keyring::Entry::new(KEYCHAIN_SERVICE, account)
            .and_then(|entry| entry.set_password(value))
            .map_err(|e| e.to_string())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, account).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// In-memory store used by tests (CI machines have no keyring daemon).
#[cfg(test)]
#[derive(Default)]
pub struct MemoryBackend(std::sync::Mutex<std::collections::HashMap<String, String>>);

#[cfg(test)]
impl SecretBackend for MemoryBackend {
    fn get(&self, account: &str) -> Result<Option<String>, String> {
        Ok(self.0.lock().unwrap().get(account).cloned())
    }
    fn set(&self, account: &str, value: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .insert(account.to_string(), value.to_string());
        Ok(())
    }
    fn delete(&self, account: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(account);
        Ok(())
    }
}

fn backend() -> &'static dyn SecretBackend {
    #[cfg(not(test))]
    {
        static KEYCHAIN: Keychain = Keychain;
        &KEYCHAIN
    }
    #[cfg(test)]
    {
        static MEMORY: std::sync::OnceLock<MemoryBackend> = std::sync::OnceLock::new();
        MEMORY.get_or_init(MemoryBackend::default)
    }
}

/// Random ID for this database, created on first use. Not a secret.
fn install_id(conn: &Connection) -> Result<String, String> {
    if let Some(id) = crate::db::get_setting(conn, INSTALL_ID_KEY)? {
        return Ok(id);
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    crate::db::set_setting(conn, INSTALL_ID_KEY, &id)?;
    Ok(id)
}

fn account(conn: &Connection, key: &str) -> Result<String, String> {
    Ok(format!("{}:{}", install_id(conn)?, key))
}

fn record_kind(conn: &Connection, kind: StorageKind) {
    let value = match kind {
        StorageKind::Keychain => "keychain",
        StorageKind::Database => "database",
    };
    let _ = crate::db::set_setting(conn, STORAGE_KIND_KEY, value);
}

/// Where secrets were stored the last time one was written.
pub fn storage_kind(conn: &Connection) -> StorageKind {
    match crate::db::get_setting(conn, STORAGE_KIND_KEY)
        .ok()
        .flatten()
        .as_deref()
    {
        Some("database") => StorageKind::Database,
        _ => StorageKind::Keychain,
    }
}

pub fn get_setting_with(
    store: &dyn SecretBackend,
    conn: &Connection,
    key: &str,
) -> Result<Option<String>, String> {
    if !is_secret(key) {
        return crate::db::get_setting(conn, key);
    }
    let acct = account(conn, key)?;
    match store.get(&acct) {
        Ok(Some(v)) => return Ok(Some(v)),
        Ok(None) => {}
        // No usable credential store: whatever is in the database is all there is.
        Err(_) => return crate::db::get_setting(conn, key),
    }
    // Migrate a plaintext value left by an older version.
    let legacy = crate::db::get_setting(conn, key)?;
    if let Some(ref value) = legacy {
        if store.set(&acct, value).is_ok() {
            crate::db::delete_setting(conn, key)?;
            record_kind(conn, StorageKind::Keychain);
        }
    }
    Ok(legacy)
}

pub fn set_setting_with(
    store: &dyn SecretBackend,
    conn: &Connection,
    key: &str,
    value: &str,
) -> Result<(), String> {
    if !is_secret(key) {
        return crate::db::set_setting(conn, key, value);
    }
    let acct = account(conn, key)?;
    match store.set(&acct, value) {
        Ok(()) => {
            // Never leave a plaintext copy behind.
            crate::db::delete_setting(conn, key)?;
            record_kind(conn, StorageKind::Keychain);
            Ok(())
        }
        Err(e) => {
            // The value itself is never logged.
            eprintln!(
                "secure-backup: no usable OS credential store ({}); keeping '{}' in the app database",
                e, key
            );
            record_kind(conn, StorageKind::Database);
            crate::db::set_setting(conn, key, value)
        }
    }
}

pub fn delete_setting_with(
    store: &dyn SecretBackend,
    conn: &Connection,
    key: &str,
) -> Result<(), String> {
    if is_secret(key) {
        let acct = account(conn, key)?;
        // Best effort: a missing or unavailable store must not block disconnecting.
        let _ = store.delete(&acct);
    }
    crate::db::delete_setting(conn, key)
}

pub fn get_setting(conn: &Connection, key: &str) -> Result<Option<String>, String> {
    get_setting_with(backend(), conn, key)
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    set_setting_with(backend(), conn, key, value)
}

pub fn delete_setting(conn: &Connection, key: &str) -> Result<(), String> {
    delete_setting_with(backend(), conn, key)
}

#[cfg(test)]
mod tests;

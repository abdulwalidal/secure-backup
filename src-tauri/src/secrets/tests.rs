use super::*;
use crate::cloud::gdrive::{GDRIVE_SETTING_REFRESH_TOKEN, GDRIVE_SETTING_USER_EMAIL};
use crate::db::init_db;

fn test_db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    init_db(&conn).unwrap();
    conn
}

/// A credential store that is never available (e.g. Linux without a keyring daemon).
struct Unavailable;
impl SecretBackend for Unavailable {
    fn get(&self, _: &str) -> Result<Option<String>, String> {
        Err("no secret service".into())
    }
    fn set(&self, _: &str, _: &str) -> Result<(), String> {
        Err("no secret service".into())
    }
    fn delete(&self, _: &str) -> Result<(), String> {
        Err("no secret service".into())
    }
}

#[test]
fn secrets_never_land_in_sqlite_when_a_store_exists() {
    let store = MemoryBackend::default();
    let conn = test_db();
    set_setting_with(&store, &conn, GDRIVE_SETTING_REFRESH_TOKEN, "1//refresh").unwrap();

    assert_eq!(
        crate::db::get_setting(&conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        None,
        "no plaintext row may exist"
    );
    assert_eq!(
        get_setting_with(&store, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        Some("1//refresh".to_string())
    );
    assert_eq!(storage_kind(&conn), StorageKind::Keychain);
}

#[test]
fn ordinary_settings_stay_in_sqlite() {
    let store = MemoryBackend::default();
    let conn = test_db();
    set_setting_with(&store, &conn, GDRIVE_SETTING_USER_EMAIL, "me@example.com").unwrap();
    assert_eq!(
        crate::db::get_setting(&conn, GDRIVE_SETTING_USER_EMAIL).unwrap(),
        Some("me@example.com".to_string())
    );
    assert!(store.0.lock().unwrap().is_empty());
}

#[test]
fn legacy_plaintext_token_is_migrated_on_first_read() {
    let store = MemoryBackend::default();
    let conn = test_db();
    // What an older version left behind.
    crate::db::set_setting(&conn, GDRIVE_SETTING_REFRESH_TOKEN, "1//old").unwrap();

    assert_eq!(
        get_setting_with(&store, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        Some("1//old".to_string())
    );
    assert_eq!(
        crate::db::get_setting(&conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        None,
        "plaintext row must be removed after migration"
    );
    assert_eq!(
        get_setting_with(&store, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        Some("1//old".to_string()),
        "value is now served from the credential store"
    );
}

#[test]
fn delete_removes_the_secret_everywhere() {
    let store = MemoryBackend::default();
    let conn = test_db();
    set_setting_with(&store, &conn, GDRIVE_SETTING_REFRESH_TOKEN, "1//gone").unwrap();
    delete_setting_with(&store, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap();
    assert_eq!(
        get_setting_with(&store, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        None
    );
    assert!(store.0.lock().unwrap().is_empty());
}

#[test]
fn falls_back_to_the_database_without_a_credential_store() {
    let conn = test_db();
    set_setting_with(
        &Unavailable,
        &conn,
        GDRIVE_SETTING_REFRESH_TOKEN,
        "1//fallback",
    )
    .unwrap();
    assert_eq!(
        get_setting_with(&Unavailable, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        Some("1//fallback".to_string())
    );
    assert_eq!(storage_kind(&conn), StorageKind::Database);
    // Disconnecting still works.
    delete_setting_with(&Unavailable, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap();
    assert_eq!(
        get_setting_with(&Unavailable, &conn, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        None
    );
}

#[test]
fn two_databases_never_share_credentials() {
    let store = MemoryBackend::default();
    let (a, b) = (test_db(), test_db());
    set_setting_with(&store, &a, GDRIVE_SETTING_REFRESH_TOKEN, "1//a").unwrap();
    assert_eq!(
        get_setting_with(&store, &b, GDRIVE_SETTING_REFRESH_TOKEN).unwrap(),
        None
    );
}

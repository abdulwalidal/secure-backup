use super::gdrive::{
    generate_oauth_state, generate_pkce, validate_oauth_state, GoogleDriveProvider,
};
use super::*;
use crate::db::{init_db, set_setting};
use rusqlite::Connection;

fn setup_test_db() -> Connection {
    let conn = Connection::open_in_memory().expect("Failed to open test in-memory database");
    init_db(&conn).expect("Failed to initialize test database schema");
    conn
}

#[test]
fn test_pkce_generation() {
    let pkce1 = generate_pkce();
    let pkce2 = generate_pkce();

    assert_ne!(pkce1.verifier, pkce2.verifier);
    assert_ne!(pkce1.challenge, pkce2.challenge);
    assert!(!pkce1.verifier.is_empty());
    assert!(!pkce1.challenge.is_empty());
}

#[test]
fn test_google_drive_status_transitions() {
    let conn = setup_test_db();
    let provider = GoogleDriveProvider;

    // 1. Initial state: Disconnected
    let status = provider
        .get_status(&conn)
        .expect("get_status should succeed");
    assert!(!status.is_connected);
    assert_eq!(status.account_email, None);
    assert_eq!(status.provider_type, CloudProviderType::GoogleDrive);

    // 2. Simulate connected by setting tokens in SQLite
    set_setting(
        &conn,
        gdrive::GDRIVE_SETTING_ACCESS_TOKEN,
        "mock_access_token_abc",
    )
    .unwrap();
    set_setting(
        &conn,
        gdrive::GDRIVE_SETTING_USER_EMAIL,
        "engineer@example.com",
    )
    .unwrap();

    let status = provider
        .get_status(&conn)
        .expect("get_status should succeed");
    assert!(status.is_connected);
    assert_eq!(
        status.account_email,
        Some("engineer@example.com".to_string())
    );

    // 3. Disconnect
    provider
        .disconnect(&conn)
        .expect("disconnect should succeed");
    let status = provider
        .get_status(&conn)
        .expect("get_status should succeed");
    assert!(!status.is_connected);
    assert_eq!(status.account_email, None);
}

#[test]
fn test_all_provider_statuses() {
    let conn = setup_test_db();
    let list = get_all_provider_statuses(&conn);

    assert_eq!(list.len(), 5);
    assert_eq!(list[0].provider_type, CloudProviderType::GoogleDrive);
    assert!(list[0].is_supported);
    assert_eq!(list[1].provider_type, CloudProviderType::Mega);
    assert!(!list[1].is_supported);
    assert_eq!(list[2].provider_type, CloudProviderType::ProtonDrive);
    assert_eq!(list[3].provider_type, CloudProviderType::Filen);
    assert_eq!(list[4].provider_type, CloudProviderType::S3);
}

#[test]
fn test_auth_url_construction() {
    let pkce = generate_pkce();
    let state = generate_oauth_state();
    let url = GoogleDriveProvider::build_auth_url(
        "mock-client-id.apps.googleusercontent.com",
        "http://127.0.0.1:8080",
        &pkce,
        &state,
    )
    .expect("build_auth_url should succeed");

    assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth"));
    assert!(url.contains("client_id=mock-client-id"));
    assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A8080"));
    assert!(url.contains("code_challenge_method=S256"));
    assert!(url.contains(&format!("state={}", state)));
}

#[test]
fn test_remote_snapshot_summary_serialization() {
    let summary = RemoteSnapshotSummary {
        snapshot_id: "snap-2026-dr-01".to_string(),
        source_name: "Personal Vault".to_string(),
        created_at: "2026-10-02T12:00:00Z".to_string(),
        total_files: 42,
        total_size_bytes: 1048576,
        is_encrypted: true,
        encryption_algorithm: Some("AES-256-GCM".to_string()),
        provider: "Google Drive".to_string(),
        vault_folder_id: "vault-folder-123".to_string(),
        snapshot_folder_id: "snap-folder-456".to_string(),
        is_imported: false,
    };

    let json = serde_json::to_string(&summary).expect("Serialization failed");
    assert!(json.contains("\"snapshot_id\":\"snap-2026-dr-01\""));
    assert!(json.contains("\"is_imported\":false"));
    assert!(json.contains("\"encryption_algorithm\":\"AES-256-GCM\""));

    let deserialized: RemoteSnapshotSummary =
        serde_json::from_str(&json).expect("Deserialization failed");
    assert_eq!(deserialized.snapshot_id, summary.snapshot_id);
    assert_eq!(deserialized.total_files, 42);
    assert!(deserialized.is_encrypted);
    assert!(!deserialized.is_imported);
}

#[test]
fn test_disaster_recovery_catalog_rebuild_simulation() {
    let mut conn = setup_test_db();

    // Verify database initially empty
    let initial_snapshots = crate::db::get_snapshots(&conn).expect("get_snapshots should succeed");
    assert!(initial_snapshots.is_empty());

    // Construct mock manifest simulated from cloud download
    let manifest = crate::models::BackupManifest {
        id: "disaster-recov-001".to_string(),
        source_path: "/home/user/Documents".to_string(),
        source_name: "Documents".to_string(),
        created_at: chrono::Utc::now(),
        total_files: 2,
        total_size_bytes: 2048,
        is_encrypted: true,
        encryption_algorithm: Some("AES-256-GCM".to_string()),
        salt_hex: Some("abcdef123456".to_string()),
        files: vec![
            crate::models::FileMetadata {
                relative_path: "secret.txt".to_string(),
                absolute_path: "/home/user/Documents/secret.txt".to_string(),
                size_bytes: 1024,
                sha256_hash: "mockhash1".to_string(),
                modified_timestamp: 1720000000,
                stored_filename: Some("550e8400-e29b-41d4-a716-446655440000.enc".to_string()),
            },
            crate::models::FileMetadata {
                relative_path: "budget.xlsx".to_string(),
                absolute_path: "/home/user/Documents/budget.xlsx".to_string(),
                size_bytes: 1024,
                sha256_hash: "mockhash2".to_string(),
                modified_timestamp: 1720000100,
                stored_filename: Some("6ba7b810-9dad-11d1-80b4-00c04fd430c8.enc".to_string()),
            },
        ],
        manifest_version: Some(2),
    };

    // Rebuild/import snapshot into SQLite
    crate::db::insert_snapshot(&mut conn, &manifest, "completed")
        .expect("insert_snapshot should succeed");
    crate::db::mark_snapshot_synced(&conn, &manifest.id)
        .expect("mark_snapshot_synced should succeed");

    crate::db::mark_file_synced(&conn, &manifest.id, "secret.txt", "cloud-file-id-1")
        .expect("mark_file_synced should succeed");
    crate::db::mark_file_synced(&conn, &manifest.id, "budget.xlsx", "cloud-file-id-2")
        .expect("mark_file_synced should succeed");

    // Verify local catalog is fully restored
    let snapshots = crate::db::get_snapshots(&conn).expect("get_snapshots should succeed");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].id, "disaster-recov-001");
    assert!(snapshots[0].cloud_synced);

    let files = crate::db::get_snapshot_files(&conn, "disaster-recov-001")
        .expect("get_snapshot_files should succeed");
    assert_eq!(files.len(), 2);
    assert!(files[0].cloud_synced);
    assert!(files[1].cloud_synced);
    assert_eq!(files[0].relative_path, "budget.xlsx");
    assert_eq!(files[0].cloud_file_id, Some("cloud-file-id-2".to_string()));
    assert_eq!(files[1].relative_path, "secret.txt");
    assert_eq!(files[1].cloud_file_id, Some("cloud-file-id-1".to_string()));
}

#[test]
fn test_encrypted_manifest_disaster_recovery_safe_representation() {
    let conn = setup_test_db();

    // Verify database initially empty
    let initial_snapshots = crate::db::get_snapshots(&conn).expect("get_snapshots should succeed");
    assert!(initial_snapshots.is_empty());

    // When an encrypted manifest exists in the cloud without local SQLite catalog:
    // RemoteSnapshotSummary must represent it safely without fabricating plaintext fields
    let remote_summary = RemoteSnapshotSummary {
        snapshot_id: "20261002_150000_SecretVault".to_string(),
        source_name: "Encrypted Snapshot (metadata locked)".to_string(),
        created_at: "2026-10-02T15:00:00Z".to_string(),
        total_files: 0,
        total_size_bytes: 0,
        is_encrypted: true,
        encryption_algorithm: Some("AES-256-GCM / Argon2id".to_string()),
        provider: "Google Drive".to_string(),
        vault_folder_id: "vault-root-999".to_string(),
        snapshot_folder_id: "folder-snap-888".to_string(),
        is_imported: false,
    };

    assert!(remote_summary.is_encrypted);
    assert!(!remote_summary.is_imported);
    assert_eq!(remote_summary.total_files, 0);
    assert_eq!(
        remote_summary.source_name,
        "Encrypted Snapshot (metadata locked)"
    );

    // Inserting locked snapshot into catalog records cloud-only state
    conn.execute(
        r#"
        INSERT INTO snapshots (
            id, source_path, source_name, created_at,
            total_files, total_size_bytes, is_encrypted,
            encryption_algorithm, salt_hex, status, cloud_synced
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1)
        "#,
        rusqlite::params![
            remote_summary.snapshot_id,
            "",
            remote_summary.source_name,
            remote_summary.created_at,
            0i64,
            0i64,
            1i64,
            "AES-256-GCM / Argon2id",
            Option::<String>::None,
            "cloud_only",
        ],
    )
    .unwrap();

    let snapshots = crate::db::get_snapshots(&conn).unwrap();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].status, "cloud_only");
    assert!(snapshots[0].is_encrypted);
}

#[test]
fn test_cloud_upload_manifest_file_selection() {
    let tmp = std::env::temp_dir().join(format!("sb_upload_test_{}", rand::random::<u32>()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let enc_path = tmp.join("manifest.json.enc");
    let plain_path = tmp.join("manifest.json");

    // Case 1: Encrypted snapshot has manifest.json.enc
    std::fs::write(&enc_path, b"SECBKP01_encrypted_manifest_bytes").unwrap();

    let chosen_upload = if enc_path.exists() {
        "manifest.json.enc"
    } else if plain_path.exists() {
        "manifest.json"
    } else {
        "none"
    };
    assert_eq!(chosen_upload, "manifest.json.enc");

    // Case 2: Plaintext/legacy snapshot only has manifest.json
    std::fs::remove_file(&enc_path).unwrap();
    std::fs::write(&plain_path, b"{\"legacy\": true}").unwrap();

    let chosen_legacy = if enc_path.exists() {
        "manifest.json.enc"
    } else if plain_path.exists() {
        "manifest.json"
    } else {
        "none"
    };
    assert_eq!(chosen_legacy, "manifest.json");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn test_get_valid_access_token_uses_cached_when_not_expired() {
    let conn = setup_test_db();

    // Set valid access token with future expiration
    set_setting(
        &conn,
        gdrive::GDRIVE_SETTING_ACCESS_TOKEN,
        "valid_cached_token",
    )
    .unwrap();
    let future_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3000;
    set_setting(
        &conn,
        gdrive::GDRIVE_SETTING_TOKEN_EXPIRES_AT,
        &future_time.to_string(),
    )
    .unwrap();
    set_setting(
        &conn,
        gdrive::GDRIVE_SETTING_REFRESH_TOKEN,
        "some_refresh_token",
    )
    .unwrap();

    let token = GoogleDriveProvider::get_valid_access_token(&conn)
        .expect("Should return cached token without making refresh request");
    assert_eq!(token, "valid_cached_token");
}

#[test]
fn test_disconnect_clears_all_auth_settings_including_expires_at() {
    let conn = setup_test_db();
    let provider = GoogleDriveProvider;

    set_setting(&conn, gdrive::GDRIVE_SETTING_ACCESS_TOKEN, "token_123").unwrap();
    set_setting(&conn, gdrive::GDRIVE_SETTING_REFRESH_TOKEN, "rt_123").unwrap();
    set_setting(&conn, gdrive::GDRIVE_SETTING_TOKEN_EXPIRES_AT, "9999999999").unwrap();
    set_setting(&conn, gdrive::GDRIVE_SETTING_USER_EMAIL, "test@example.com").unwrap();

    provider
        .disconnect(&conn)
        .expect("Disconnect should succeed");

    assert!(
        crate::db::get_setting(&conn, gdrive::GDRIVE_SETTING_ACCESS_TOKEN)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::db::get_setting(&conn, gdrive::GDRIVE_SETTING_REFRESH_TOKEN)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::db::get_setting(&conn, gdrive::GDRIVE_SETTING_TOKEN_EXPIRES_AT)
            .unwrap()
            .is_none()
    );
    assert!(
        crate::db::get_setting(&conn, gdrive::GDRIVE_SETTING_USER_EMAIL)
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_retry_transient_status_classification() {
    use super::retry::is_transient_status;

    // Transient codes that should trigger a retry
    assert!(is_transient_status(408));
    assert!(is_transient_status(429));
    assert!(is_transient_status(500));
    assert!(is_transient_status(502));
    assert!(is_transient_status(503));
    assert!(is_transient_status(504));

    // Permanent client errors that must fail fast
    assert!(!is_transient_status(200));
    assert!(!is_transient_status(400));
    assert!(!is_transient_status(401));
    assert!(!is_transient_status(403));
    assert!(!is_transient_status(404));
}

#[test]
fn test_retry_cloud_error_string_detection() {
    use super::gdrive::GoogleDriveProvider;

    assert!(GoogleDriveProvider::is_retryable_cloud_error(
        "Operation timed out"
    ));
    assert!(GoogleDriveProvider::is_retryable_cloud_error(
        "Connection refused"
    ));
    assert!(GoogleDriveProvider::is_retryable_cloud_error(
        "Google Drive API rate limit exceeded (429)"
    ));
    assert!(GoogleDriveProvider::is_retryable_cloud_error(
        "Service Unavailable (503)"
    ));
    assert!(GoogleDriveProvider::is_retryable_cloud_error(
        "Gateway Timeout (504)"
    ));

    // Permanent errors must not be retried
    assert!(!GoogleDriveProvider::is_retryable_cloud_error(
        "File not found (404)"
    ));
    assert!(!GoogleDriveProvider::is_retryable_cloud_error(
        "Access forbidden (403)"
    ));
    assert!(!GoogleDriveProvider::is_retryable_cloud_error(
        "Invalid syntax in request"
    ));
}

#[test]
fn test_execute_with_retry_succeeds_on_first_try() {
    use super::retry::{execute_with_retry, RetryConfig};

    let config = RetryConfig::for_test();
    let mut call_count = 0;

    let res = execute_with_retry(
        &config,
        "test_op",
        || {
            call_count += 1;
            Ok::<_, String>("success")
        },
        |_| true,
    );

    assert_eq!(res.unwrap(), "success");
    assert_eq!(call_count, 1);
}

#[test]
fn test_execute_with_retry_succeeds_after_transient_failures() {
    use super::retry::{execute_with_retry, RetryConfig};

    let config = RetryConfig::for_test();
    let mut attempts = 0;

    let res = execute_with_retry(
        &config,
        "test_op_transient",
        || {
            attempts += 1;
            if attempts < 3 {
                Err("Server error (503)".to_string())
            } else {
                Ok("recovered_payload")
            }
        },
        |err| err.contains("503"),
    );

    assert_eq!(res.unwrap(), "recovered_payload");
    assert_eq!(attempts, 3);
}

#[test]
fn test_execute_with_retry_stops_on_permanent_error() {
    use super::retry::{execute_with_retry, RetryConfig};

    let config = RetryConfig::for_test();
    let mut attempts = 0;

    let res = execute_with_retry(
        &config,
        "test_op_permanent",
        || {
            attempts += 1;
            Err::<(), _>("Unauthorized (401)".to_string())
        },
        |err| err.contains("503"), // Only retry on 503
    );

    assert!(res.is_err());
    assert_eq!(attempts, 1); // Should immediately fail without looping
}

#[test]
fn test_execute_with_retry_exhausts_attempts() {
    use super::retry::{execute_with_retry, RetryConfig};

    let config = RetryConfig {
        max_attempts: 3,
        initial_delay_ms: 1,
        max_delay_ms: 5,
        backoff_factor: 2,
    };
    let mut attempts = 0;

    let res = execute_with_retry(
        &config,
        "test_op_exhausted",
        || {
            attempts += 1;
            Err::<(), _>("Gateway Timeout (504)".to_string())
        },
        |err| err.contains("504"),
    );

    assert!(res.is_err());
    assert_eq!(attempts, 3);
}

#[test]
fn test_oauth_state_generation() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use std::collections::HashSet;

    let mut generated_states = HashSet::new();

    for _ in 0..50 {
        let state = generate_oauth_state();

        // High entropy: states should not collide
        assert!(
            generated_states.insert(state.clone()),
            "Duplicate state generated"
        );

        // 32 bytes encoded in URL-safe unpadded base64 produces 43 characters
        assert_eq!(state.len(), 43);

        // Verify valid base64url characters without padding
        assert!(!state.contains('='));
        assert!(state
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));

        // Verify that decoding yields exactly 32 bytes
        let decoded = URL_SAFE_NO_PAD
            .decode(&state)
            .expect("State must be valid base64url");
        assert_eq!(decoded.len(), 32);
    }
}

#[test]
fn test_build_auth_url_state_parameter() {
    let pkce = generate_pkce();
    let state = generate_oauth_state();
    let url_str = GoogleDriveProvider::build_auth_url(
        "test-client-id",
        "http://127.0.0.1:9090",
        &pkce,
        &state,
    )
    .expect("Failed to build auth url");

    let parsed = url::Url::parse(&url_str).expect("Valid url");
    let mut found_state = None;
    for (k, v) in parsed.query_pairs() {
        if k == "state" {
            found_state = Some(v.to_string());
        }
    }
    assert_eq!(found_state, Some(state));
}

#[test]
fn test_oauth_state_validation() {
    let state = generate_oauth_state();

    // 1. Valid state succeeds
    assert_eq!(validate_oauth_state(Some(&state), &state), Ok(()));

    // 2. Missing state is rejected
    let missing_err = validate_oauth_state(None, &state).unwrap_err();
    assert_eq!(
        missing_err,
        "OAuth callback is missing the required state parameter (possible CSRF attack)."
    );

    // 3. Mismatched state is rejected
    let mismatched_err =
        validate_oauth_state(Some("attacker-controlled-state"), &state).unwrap_err();
    assert_eq!(
        mismatched_err,
        "OAuth callback state mismatch (possible CSRF or forgery attempt)."
    );

    // 4. Replayed or stale state cannot match a freshly generated state
    let stale_state = generate_oauth_state();
    let fresh_state = generate_oauth_state();
    assert_ne!(stale_state, fresh_state);
    let stale_err = validate_oauth_state(Some(&stale_state), &fresh_state).unwrap_err();
    assert_eq!(
        stale_err,
        "OAuth callback state mismatch (possible CSRF or forgery attempt)."
    );
}

#[test]
fn test_simulated_callback_flow() {
    let expected_state = generate_oauth_state();

    // Simulated callback query with matching state
    let valid_callback = format!(
        "http://localhost:8080/?code=auth_code_123&state={}",
        expected_state
    );
    let parsed_valid = url::Url::parse(&valid_callback).unwrap();
    let mut code = None;
    let mut state = None;
    for (k, v) in parsed_valid.query_pairs() {
        if k == "code" {
            code = Some(v.to_string());
        } else if k == "state" {
            state = Some(v.to_string());
        }
    }
    assert_eq!(code.as_deref(), Some("auth_code_123"));
    assert!(validate_oauth_state(state.as_deref(), &expected_state).is_ok());

    // Simulated callback query without state
    let missing_state_callback = "http://localhost:8080/?code=auth_code_123";
    let parsed_missing = url::Url::parse(missing_state_callback).unwrap();
    let mut state = None;
    for (k, v) in parsed_missing.query_pairs() {
        if k == "state" {
            state = Some(v.to_string());
        }
    }
    let missing_res = validate_oauth_state(state.as_deref(), &expected_state);
    assert_eq!(
        missing_res.unwrap_err(),
        "OAuth callback is missing the required state parameter (possible CSRF attack)."
    );

    // Simulated callback query with forged state
    let forged_callback = "http://localhost:8080/?code=auth_code_123&state=forged_state";
    let parsed_forged = url::Url::parse(forged_callback).unwrap();
    let mut state = None;
    for (k, v) in parsed_forged.query_pairs() {
        if k == "state" {
            state = Some(v.to_string());
        }
    }
    let forged_res = validate_oauth_state(state.as_deref(), &expected_state);
    assert_eq!(
        forged_res.unwrap_err(),
        "OAuth callback state mismatch (possible CSRF or forgery attempt)."
    );
}

// ---- OAuth credential resolution & callback handling ----

use super::gdrive::{
    describe_oauth_error, html_escape, parse_oauth_callback, resolve_credentials_from,
    CredentialSource, GOOGLE_DRIVE_SCOPE,
};

#[test]
fn test_custom_credentials_override_builtin() {
    let creds = resolve_credentials_from(
        Some("custom.apps.googleusercontent.com"),
        Some("custom-secret"),
        Some("builtin.apps.googleusercontent.com"),
        Some("builtin-secret"),
    )
    .unwrap();
    assert_eq!(creds.source, CredentialSource::Custom);
    assert_eq!(creds.client_id, "custom.apps.googleusercontent.com");
    assert_eq!(creds.client_secret.as_deref(), Some("custom-secret"));
}

#[test]
fn test_builtin_credentials_used_when_no_custom() {
    let creds = resolve_credentials_from(
        None,
        None,
        Some("builtin.apps.googleusercontent.com"),
        Some("builtin-secret"),
    )
    .unwrap();
    assert_eq!(creds.source, CredentialSource::Builtin);
    assert_eq!(creds.client_secret.as_deref(), Some("builtin-secret"));
}

#[test]
fn test_blank_values_are_treated_as_missing() {
    let err = resolve_credentials_from(Some("  "), Some("x"), Some(""), None).unwrap_err();
    assert!(err.contains("isn't configured"));
}

#[test]
fn test_set_custom_credentials_validates_and_disconnects() {
    let conn = setup_test_db();
    set_setting(&conn, "gdrive_access_token", "old-token").unwrap();

    let bad = GoogleDriveProvider::set_custom_credentials(&conn, "not-a-client-id", None);
    assert!(bad.is_err());

    let src = GoogleDriveProvider::set_custom_credentials(
        &conn,
        "123-abc.apps.googleusercontent.com",
        Some("GOCSPX-test"),
    )
    .unwrap();
    assert_eq!(src, CredentialSource::Custom);
    // Changing the OAuth client must drop tokens issued to the previous client.
    assert!(crate::db::get_setting(&conn, "gdrive_access_token")
        .unwrap()
        .is_none());

    // Clearing reverts to built-in (or missing when the build has none).
    let src = GoogleDriveProvider::set_custom_credentials(&conn, "", None).unwrap();
    assert_ne!(src, CredentialSource::Custom);
}

#[test]
fn test_parse_oauth_callback_ignores_unrelated_requests() {
    assert_eq!(parse_oauth_callback("/favicon.ico"), None);
    assert_eq!(parse_oauth_callback("/"), None);

    let ok = parse_oauth_callback("/?state=abc&code=4%2F0xyz&scope=email").unwrap();
    assert_eq!(ok.code.as_deref(), Some("4/0xyz"));
    assert_eq!(ok.state.as_deref(), Some("abc"));

    let denied = parse_oauth_callback("/?error=access_denied&state=abc").unwrap();
    assert_eq!(denied.error.as_deref(), Some("access_denied"));
}

#[test]
fn test_oauth_error_page_is_escaped_and_explained() {
    assert_eq!(
        html_escape("<script>alert('x')</script>"),
        "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;"
    );
    let msg = describe_oauth_error("access_denied");
    assert!(msg.contains("Testing mode"));
    assert!(msg.contains("Test users"));
}

#[test]
fn test_scopes_are_non_sensitive_only() {
    let scopes: Vec<&str> = GOOGLE_DRIVE_SCOPE.split(' ').collect();
    assert_eq!(
        scopes,
        vec![
            "https://www.googleapis.com/auth/drive.file",
            "openid",
            "email"
        ]
    );
}

// ---- Drive helper regression tests ----

use super::gdrive::{collect_paginated, escape_drive_q, parse_range_end, plaintext_cloud_name};

#[test]
fn test_drive_listing_follows_every_page() {
    // Simulates Drive returning 100 results per page across 3 pages (250 files).
    let mut calls = 0;
    let all = collect_paginated(|token| {
        calls += 1;
        let (start, next) = match token {
            None => (0, Some("p2".to_string())),
            Some("p2") => (100, Some("p3".to_string())),
            Some("p3") => (200, None),
            Some(other) => panic!("unexpected token {}", other),
        };
        let end = if next.is_some() { start + 100 } else { 250 };
        Ok(((start..end).collect::<Vec<u32>>(), next))
    })
    .unwrap();
    assert_eq!(calls, 3);
    assert_eq!(all.len(), 250);
    assert_eq!(all[249], 249);
}

#[test]
fn test_drive_query_escaping() {
    assert_eq!(escape_drive_q("O'Brien"), "O\\'Brien");
    assert_eq!(escape_drive_q("back\\slash"), "back\\\\slash");
    assert_eq!(escape_drive_q("a\\'b"), "a\\\\\\'b");
}

#[test]
fn test_plaintext_cloud_names_are_unique_opaque_and_accepted_at_restore() {
    let a = plaintext_cloud_name("README.md");
    let b = plaintext_cloud_name("docs/README.md");
    assert_ne!(a, b);
    assert_eq!(a, plaintext_cloud_name("README.md"));
    assert!(!a.contains("README"));
    assert!(crate::restore::is_valid_opaque_stored_filename(&a));
    assert!(!crate::restore::is_valid_opaque_stored_filename(
        "README.md.bin"
    ));
}

#[test]
fn test_resumable_range_header_parsing() {
    assert_eq!(parse_range_end("bytes=0-8388607"), Some(8388607));
    assert_eq!(parse_range_end("garbage"), None);
}

#[test]
fn test_http_status_errors_are_retryable() {
    assert!(GoogleDriveProvider::is_retryable_cloud_error(
        "Failed to list Google Drive files (429): rate limited"
    ));
    assert!(GoogleDriveProvider::is_retryable_cloud_error(
        "Drive file upload failed (403): {\"reason\": \"userRateLimitExceeded\"}"
    ));
    assert!(!GoogleDriveProvider::is_retryable_cloud_error(
        "Drive file upload failed (401): invalid credentials"
    ));
}

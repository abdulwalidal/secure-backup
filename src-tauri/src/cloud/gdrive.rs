use super::retry::{execute_with_retry, RetryConfig};
use super::{CloudConnectionStatus, CloudProvider, CloudProviderType};
use crate::db::{delete_setting, get_setting, set_setting};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::TcpListener;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub const GDRIVE_SETTING_ACCESS_TOKEN: &str = "gdrive_access_token";
pub const GDRIVE_SETTING_REFRESH_TOKEN: &str = "gdrive_refresh_token";
pub const GDRIVE_SETTING_TOKEN_EXPIRES_AT: &str = "gdrive_token_expires_at";
pub const GDRIVE_SETTING_USER_EMAIL: &str = "gdrive_user_email";
pub const GDRIVE_SETTING_CLIENT_ID: &str = "gdrive_client_id";
pub const GDRIVE_SETTING_CLIENT_SECRET: &str = "gdrive_client_secret";

/// OAuth client credentials baked into this build at compile time.
///
/// Populated from `SB_GDRIVE_CLIENT_ID` / `SB_GDRIVE_CLIENT_SECRET`, either exported in the
/// build environment (e.g. GitHub Actions secrets for release builds) or read by `build.rs`
/// from a git-ignored `src-tauri/.env` file. Google "Desktop app" OAuth clients require the
/// client secret at the token endpoint even with PKCE; Google documents that this secret is
/// not treated as confidential for installed applications.
const BUILTIN_CLIENT_ID: Option<&str> = option_env!("SB_GDRIVE_CLIENT_ID");
const BUILTIN_CLIENT_SECRET: Option<&str> = option_env!("SB_GDRIVE_CLIENT_SECRET");

/// How long the loopback listener waits for the user to finish Google sign-in (2FA included).
const OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);

const GOOGLE_AUTH_ENDPOINT: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_USERINFO_ENDPOINT: &str = "https://openidconnect.googleapis.com/v1/userinfo";
/// Only non-sensitive scopes, so the consent screen can be published to Production
/// without Google's app verification process.
pub const GOOGLE_DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file openid email";

/// Where the OAuth client credentials in use came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialSource {
    /// Entered by the user in Settings (stored in `app_settings`).
    Custom,
    /// Compiled into this build.
    Builtin,
    /// Neither is available: Google Drive cannot be used until the user adds credentials.
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthClientCredentials {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub source: CredentialSource,
}

pub const MISSING_CREDENTIALS_ERROR: &str = "Google Drive isn't configured in this build. \
Add your own Google OAuth client (Desktop app type) in Settings → Advanced, \
or build the app with SB_GDRIVE_CLIENT_ID and SB_GDRIVE_CLIENT_SECRET set (see docs/GOOGLE_OAUTH_SETUP.md).";

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// Pure credential resolution: a user-supplied client wins over the compiled-in one.
pub fn resolve_credentials_from(
    custom_id: Option<&str>,
    custom_secret: Option<&str>,
    builtin_id: Option<&str>,
    builtin_secret: Option<&str>,
) -> Result<OAuthClientCredentials, String> {
    if let Some(client_id) = non_empty(custom_id) {
        return Ok(OAuthClientCredentials {
            client_id,
            client_secret: non_empty(custom_secret),
            source: CredentialSource::Custom,
        });
    }
    if let Some(client_id) = non_empty(builtin_id) {
        return Ok(OAuthClientCredentials {
            client_id,
            client_secret: non_empty(builtin_secret),
            source: CredentialSource::Builtin,
        });
    }
    Err(MISSING_CREDENTIALS_ERROR.to_string())
}

/// Escapes text for safe interpolation into the loopback callback HTML page.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Turns Google's OAuth `error` callback codes into guidance a user can act on.
pub fn describe_oauth_error(code: &str) -> String {
    match code {
        "access_denied" => "Google denied access. Either you declined the consent screen, or this \
app's Google Cloud OAuth consent screen is still in Testing mode and your account is not on its \
Test users list. The app owner must publish the consent screen to Production \
(see docs/GOOGLE_OAUTH_SETUP.md), or you can use your own OAuth client in Settings → Advanced."
            .to_string(),
        "invalid_client" | "unauthorized_client" => "Google rejected this app's OAuth client ID. \
Check that the client exists, is of type \"Desktop app\", and that the ID/secret are correct."
            .to_string(),
        other => format!("Google authorization failed: {}", other),
    }
}

#[derive(Default)]
pub struct GoogleDriveProvider;

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    token_type: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UserInfoResponse {
    email: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PkcePair {
    pub verifier: String,
    pub challenge: String,
}

pub fn generate_pkce() -> PkcePair {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);

    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let hash = hasher.finalize();
    let challenge = URL_SAFE_NO_PAD.encode(hash);

    PkcePair {
        verifier,
        challenge,
    }
}

pub fn generate_oauth_state() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn validate_oauth_state(
    callback_state: Option<&str>,
    expected_state: &str,
) -> Result<(), String> {
    match callback_state {
        None => Err(
            "OAuth callback is missing the required state parameter (possible CSRF attack)."
                .to_string(),
        ),
        Some(actual) if actual != expected_state => {
            Err("OAuth callback state mismatch (possible CSRF or forgery attempt).".to_string())
        }
        Some(_) => Ok(()),
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct OAuthCallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

/// Parses the loopback request path. Returns `None` when the request carries none of the
/// OAuth callback parameters (so it is not the redirect we are waiting for).
pub fn parse_oauth_callback(request_path: &str) -> Option<OAuthCallbackParams> {
    let parsed = Url::parse(&format!("http://localhost{}", request_path)).ok()?;
    let mut params = OAuthCallbackParams::default();
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "code" => params.code = Some(v.to_string()),
            "state" => params.state = Some(v.to_string()),
            "error" => params.error = Some(v.to_string()),
            _ => {}
        }
    }
    if params.code.is_none() && params.state.is_none() && params.error.is_none() {
        None
    } else {
        Some(params)
    }
}

// ---------------------------------------------------------------------------
// Google Drive REST helpers
// ---------------------------------------------------------------------------

const DRIVE_FILES_URL: &str = "https://www.googleapis.com/drive/v3/files";
const DRIVE_UPLOAD_URL: &str = "https://www.googleapis.com/upload/drive/v3/files";
pub const VAULT_FOLDER_NAME: &str = "Secure Backup Vault";
const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
/// Files up to this size use a single multipart request (Google's documented limit).
pub const SIMPLE_UPLOAD_LIMIT: u64 = 5 * 1024 * 1024;
/// Resumable upload chunk size; Google requires a multiple of 256 KiB.
pub const RESUMABLE_CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// What to upload: an in-memory payload (manifests) or a file streamed from disk.
pub enum UploadSource<'a> {
    Bytes(&'a [u8]),
    File(&'a std::path::Path),
}

#[derive(Deserialize)]
struct DriveFileEntry {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DriveFileListPage {
    #[serde(default)]
    files: Vec<DriveFileEntry>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct CreatedFile {
    id: String,
}

/// Escapes a value for use inside single quotes in a Drive `q` query.
pub fn escape_drive_q(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\'', "\\'")
}

/// Repeatedly calls `fetch_page(page_token)` and concatenates results until no next token.
pub fn collect_paginated<T, F>(mut fetch_page: F) -> Result<Vec<T>, String>
where
    F: FnMut(Option<&str>) -> Result<(Vec<T>, Option<String>), String>,
{
    let mut all = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..100_000 {
        let (items, next) = fetch_page(token.as_deref())?;
        all.extend(items);
        match next {
            Some(t) if !t.is_empty() => token = Some(t),
            _ => return Ok(all),
        }
    }
    Err("Google Drive listing did not finish (too many pages).".to_string())
}

/// Opaque, deterministic Drive name for a file of an unencrypted snapshot.
/// Unique per relative path, so same-named files in different folders never collide,
/// and stable across re-syncs so partial uploads can resume.
pub fn plaintext_cloud_name(relative_path: &str) -> String {
    format!(
        "{}.bin",
        crate::hashing::hash_bytes(relative_path.replace('\\', "/").as_bytes())
    )
}

/// Formats a failed HTTP response as "context (STATUS): body" so retry logic can read the code.
fn http_error(context: &str, res: reqwest::blocking::Response) -> String {
    let code = res.status().as_u16();
    let body: String = res.text().unwrap_or_default().chars().take(800).collect();
    format!("{} ({}): {}", context, code, body)
}

fn http_client(timeout: Option<Duration>) -> Result<reqwest::blocking::Client, String> {
    let mut builder = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        // Resumable uploads answer 308 without a Location header; never treat it as a redirect.
        .redirect(reqwest::redirect::Policy::none());
    if let Some(t) = timeout {
        builder = builder.timeout(t);
    }
    builder
        .build()
        .map_err(|e| format!("HTTP client init failed: {}", e))
}

impl GoogleDriveProvider {
    /// Resolves the OAuth client to use: user override in Settings, else the compiled-in client.
    pub fn resolve_credentials(conn: &Connection) -> Result<OAuthClientCredentials, String> {
        let custom_id = get_setting(conn, GDRIVE_SETTING_CLIENT_ID).ok().flatten();
        let custom_secret = get_setting(conn, GDRIVE_SETTING_CLIENT_SECRET)
            .ok()
            .flatten();
        resolve_credentials_from(
            custom_id.as_deref(),
            custom_secret.as_deref(),
            BUILTIN_CLIENT_ID,
            BUILTIN_CLIENT_SECRET,
        )
    }

    /// Reports where credentials come from without exposing them.
    pub fn credential_source(conn: &Connection) -> CredentialSource {
        Self::resolve_credentials(conn)
            .map(|c| c.source)
            .unwrap_or(CredentialSource::Missing)
    }

    /// Stores (or, when `client_id` is blank, clears) a user-supplied OAuth client.
    /// Changing the client invalidates existing tokens, so the session is disconnected.
    pub fn set_custom_credentials(
        conn: &Connection,
        client_id: &str,
        client_secret: Option<&str>,
    ) -> Result<CredentialSource, String> {
        let id = client_id.trim();
        if id.is_empty() {
            delete_setting(conn, GDRIVE_SETTING_CLIENT_ID)?;
            delete_setting(conn, GDRIVE_SETTING_CLIENT_SECRET)?;
        } else {
            if !id.ends_with(".apps.googleusercontent.com") {
                return Err(
                    "That doesn't look like a Google OAuth client ID (it should end with .apps.googleusercontent.com)."
                        .to_string(),
                );
            }
            set_setting(conn, GDRIVE_SETTING_CLIENT_ID, id)?;
            match non_empty(client_secret) {
                Some(secret) => set_setting(conn, GDRIVE_SETTING_CLIENT_SECRET, &secret)?,
                None => delete_setting(conn, GDRIVE_SETTING_CLIENT_SECRET)?,
            }
        }
        GoogleDriveProvider.disconnect(conn)?;
        Ok(Self::credential_source(conn))
    }

    /// Starts an OAuth 2.0 PKCE flow by creating a local loopback server,
    /// returning the Google authorization URL and listening port.
    pub fn build_auth_url(
        client_id: &str,
        redirect_uri: &str,
        pkce: &PkcePair,
        state: &str,
    ) -> Result<String, String> {
        let mut url = Url::parse(GOOGLE_AUTH_ENDPOINT)
            .map_err(|e| format!("Invalid auth endpoint URL: {}", e))?;

        url.query_pairs_mut()
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", GOOGLE_DRIVE_SCOPE)
            .append_pair("code_challenge", &pkce.challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", state)
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent");

        Ok(url.to_string())
    }

    /// Performs the full loopback authorization flow:
    /// 1. Binds an ephemeral local TCP port on 127.0.0.1.
    /// 2. Builds the Google consent URL with PKCE and the loopback redirect URI.
    /// 3. Opens the URL in the system browser.
    /// 4. Waits for the browser callback, extracts code, and exchanges for tokens.
    pub fn perform_oauth_flow(conn: &mut Connection) -> Result<CloudConnectionStatus, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Failed to bind loopback TCP port: {}", e))?;
        let port = listener
            .local_addr()
            .map_err(|e| format!("Failed to read local port: {}", e))?
            .port();

        let redirect_uri = format!("http://127.0.0.1:{}", port);
        let pkce = generate_pkce();
        let state = generate_oauth_state();
        let creds = Self::resolve_credentials(conn)?;

        let auth_url = Self::build_auth_url(&creds.client_id, &redirect_uri, &pkce, &state)?;

        let server = tiny_http::Server::from_listener(listener, None)
            .map_err(|e| format!("Failed to initialize HTTP loopback server: {}", e))?;

        // Open the browser to Google Login
        if let Err(e) = open::that(&auth_url) {
            eprintln!("Could not automatically open browser: {}", e);
        }

        let callback = Self::await_oauth_callback(&server, OAUTH_CALLBACK_TIMEOUT)?;
        let (request, params) = callback;

        if let Some(err) = params.error {
            let message = describe_oauth_error(&err);
            Self::respond_html(request, "Google Authorization Failed", &message, false);
            return Err(message);
        }

        if let Err(err_msg) = validate_oauth_state(params.state.as_deref(), &state) {
            Self::respond_html(request, "Security Verification Failed", &err_msg, false);
            return Err(err_msg);
        }

        let code = match params.code {
            Some(code) => code,
            None => {
                let msg = "No authorization code found in callback query.".to_string();
                Self::respond_html(request, "Google Authorization Failed", &msg, false);
                return Err(msg);
            }
        };

        Self::respond_html(
            request,
            "✓ Secure Backup Connected!",
            "Google Drive authorization was successful.",
            true,
        );

        // Exchange the code for tokens
        let tokens = Self::exchange_code_for_tokens(
            &code,
            &redirect_uri,
            &creds.client_id,
            creds.client_secret.as_deref(),
            &pkce.verifier,
        )?;

        // Fetch user email
        let email = Self::fetch_user_email(&tokens.access_token)
            .unwrap_or_else(|_| "Google Drive User".to_string());

        // Save tokens into SQLite app_settings
        set_setting(conn, GDRIVE_SETTING_ACCESS_TOKEN, &tokens.access_token)?;
        if let Some(refresh_token) = tokens.refresh_token {
            set_setting(conn, GDRIVE_SETTING_REFRESH_TOKEN, &refresh_token)?;
        }
        if let Some(expires_in) = tokens.expires_in {
            let expires_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                + expires_in;
            set_setting(
                conn,
                GDRIVE_SETTING_TOKEN_EXPIRES_AT,
                &expires_at.to_string(),
            )?;
        }
        set_setting(conn, GDRIVE_SETTING_USER_EMAIL, &email)?;

        Ok(CloudConnectionStatus {
            provider_type: CloudProviderType::GoogleDrive,
            name: CloudProviderType::GoogleDrive.display_name().to_string(),
            is_connected: true,
            is_supported: true,
            account_email: Some(email),
            storage_used_bytes: None,
            storage_total_bytes: Some(15 * 1024 * 1024 * 1024), // 15 GB free tier baseline
        })
    }

    /// Waits for the browser to hit the loopback redirect. Requests that are not an OAuth
    /// callback (e.g. `/favicon.ico`, port probes) get a 404 and are ignored.
    fn await_oauth_callback(
        server: &tiny_http::Server,
        timeout: Duration,
    ) -> Result<(tiny_http::Request, OAuthCallbackParams), String> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(
                    "Google sign-in timed out after 5 minutes. Please try again.".to_string(),
                );
            }
            let request = server
                .recv_timeout(remaining)
                .map_err(|e| format!("HTTP receive error: {}", e))?
                .ok_or_else(|| {
                    "Google sign-in timed out after 5 minutes. Please try again.".to_string()
                })?;

            match parse_oauth_callback(request.url()) {
                Some(params) => return Ok((request, params)),
                None => {
                    let _ = request.respond(tiny_http::Response::empty(404));
                }
            }
        }
    }

    fn respond_html(request: tiny_http::Request, title: &str, message: &str, ok: bool) {
        let color = if ok { "#10b981" } else { "#f43f5e" };
        let html = format!(
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Secure Backup</title></head>\
             <body style='font-family: sans-serif; text-align: center; padding: 50px; background: #0f172a; color: #f8fafc;'>\
             <h2 style='color: {color};'>{title}</h2><p>{message}</p>\
             <p style='color: #94a3b8;'>You can close this tab and return to Secure Backup.</p>\
             </body></html>",
            color = color,
            title = html_escape(title),
            message = html_escape(message),
        );
        let response = tiny_http::Response::from_string(html).with_header(
            tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
                .expect("static header is valid"),
        );
        let _ = request.respond(response);
    }

    fn exchange_code_for_tokens(
        code: &str,
        redirect_uri: &str,
        client_id: &str,
        client_secret: Option<&str>,
        code_verifier: &str,
    ) -> Result<TokenResponse, String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("Failed to create HTTP client: {}", e))?;

        let mut form_params = vec![
            ("code", code),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("grant_type", "authorization_code"),
            ("code_verifier", code_verifier),
        ];

        if let Some(sec) = client_secret {
            form_params.push(("client_secret", sec));
        }

        let res = client
            .post(GOOGLE_TOKEN_ENDPOINT)
            .form(&form_params)
            .send()
            .map_err(|e| format!("Network request to Google token endpoint failed: {}", e))?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().unwrap_or_default();
            if body.contains("invalid_client") || body.contains("unauthorized_client") {
                return Err(describe_oauth_error("invalid_client"));
            }
            if body.contains("client_secret is missing") {
                return Err(
                    "Google requires the OAuth client secret for Desktop app clients. Add it in Settings → Advanced \
                     (or set SB_GDRIVE_CLIENT_SECRET when building)."
                        .to_string(),
                );
            }
            return Err(format!("Token exchange failed ({}): {}", status, body));
        }

        let token_data: TokenResponse = res
            .json()
            .map_err(|e| format!("Failed to parse Google token JSON: {}", e))?;

        Ok(token_data)
    }

    fn fetch_user_email(access_token: &str) -> Result<String, String> {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("HTTP client init failed: {}", e))?;

        let res = client
            .get(GOOGLE_USERINFO_ENDPOINT)
            .bearer_auth(access_token)
            .send()
            .map_err(|e| format!("Failed to contact Google userinfo: {}", e))?;

        if !res.status().is_success() {
            return Err(format!(
                "Userinfo query failed with status {}",
                res.status()
            ));
        }

        let user_info: UserInfoResponse = res
            .json()
            .map_err(|e| format!("Failed to parse userinfo response: {}", e))?;

        user_info
            .email
            .ok_or_else(|| "No email address found in Google profile".to_string())
    }

    /// Refreshes the Google OAuth access token using the stored refresh_token.
    pub fn refresh_access_token(conn: &Connection) -> Result<String, String> {
        let refresh_token = get_setting(conn, GDRIVE_SETTING_REFRESH_TOKEN)?
            .ok_or_else(|| "No refresh token available to renew session.".to_string())?;

        let creds = Self::resolve_credentials(conn)?;

        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("Failed to create HTTP client: {}", e))?;

        let mut form_params = vec![
            ("client_id", creds.client_id.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
        ];

        if let Some(ref sec) = creds.client_secret {
            form_params.push(("client_secret", sec.as_str()));
        }

        let retry_config = RetryConfig::default();
        let res = execute_with_retry(
            &retry_config,
            "refresh_access_token",
            || {
                client
                    .post(GOOGLE_TOKEN_ENDPOINT)
                    .form(&form_params)
                    .send()
                    .map_err(|e| format!("Token refresh network request failed: {}", e))
            },
            |err| Self::is_retryable_cloud_error(err),
        )?;

        if !res.status().is_success() {
            let status = res.status();
            let body = res.text().unwrap_or_default();

            // If refresh token was revoked, expired, or invalid, clear stale credentials
            if body.contains("invalid_client") || body.contains("unauthorized_client") {
                return Err(describe_oauth_error("invalid_client"));
            }
            if status.as_u16() == 400 || status.as_u16() == 401 || body.contains("invalid_grant") {
                let _ = delete_setting(conn, GDRIVE_SETTING_ACCESS_TOKEN);
                let _ = delete_setting(conn, GDRIVE_SETTING_REFRESH_TOKEN);
                let _ = delete_setting(conn, GDRIVE_SETTING_TOKEN_EXPIRES_AT);
                return Err("Google Drive session expired or revoked. Please reconnect Google Drive in Settings.".to_string());
            }

            return Err(format!("Token refresh rejected ({}): {}", status, body));
        }

        let token_data: TokenResponse = res
            .json()
            .map_err(|e| format!("Failed to parse refreshed token JSON: {}", e))?;

        set_setting(conn, GDRIVE_SETTING_ACCESS_TOKEN, &token_data.access_token)?;

        if let Some(new_rt) = token_data.refresh_token {
            set_setting(conn, GDRIVE_SETTING_REFRESH_TOKEN, &new_rt)?;
        }

        if let Some(expires_in) = token_data.expires_in {
            let expires_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                + expires_in;
            set_setting(
                conn,
                GDRIVE_SETTING_TOKEN_EXPIRES_AT,
                &expires_at.to_string(),
            )?;
        }

        Ok(token_data.access_token)
    }

    /// Retrieves the current access token, or automatically refreshes it using the refresh token if expired.
    pub fn get_valid_access_token(conn: &Connection) -> Result<String, String> {
        let access_token = get_setting(conn, GDRIVE_SETTING_ACCESS_TOKEN)?;
        let has_refresh_token = get_setting(conn, GDRIVE_SETTING_REFRESH_TOKEN)?.is_some();

        if !has_refresh_token && access_token.is_none() {
            return Err(
                "Google Drive is not connected. Please connect in Settings first.".to_string(),
            );
        }

        // If we have a refresh token, check whether the access token is missing or expired
        if has_refresh_token {
            let is_expired =
                if let Some(expires_at_str) = get_setting(conn, GDRIVE_SETTING_TOKEN_EXPIRES_AT)? {
                    if let Ok(expires_at) = expires_at_str.parse::<u64>() {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        // Proactively refresh if within 60 seconds of expiration or already expired
                        now + 60 >= expires_at
                    } else {
                        true
                    }
                } else {
                    // If there is no expiration timestamp recorded (e.g. legacy/upgrade), refresh to establish one
                    true
                };

            if access_token.is_none() || is_expired {
                return Self::refresh_access_token(conn);
            }
        }

        if let Some(token) = access_token {
            return Ok(token);
        }

        Err("Google Drive is not connected. Please connect in Settings first.".to_string())
    }

    /// Lists every file matching a Drive `q` query, following `nextPageToken` until the end.
    pub fn drive_list(access_token: &str, query: &str) -> Result<Vec<(String, String)>, String> {
        let client = http_client(Some(Duration::from_secs(30)))?;
        collect_paginated(|page_token| {
            execute_with_retry(
                &RetryConfig::default(),
                "drive_list",
                || {
                    let mut params: Vec<(&str, &str)> = vec![
                        ("q", query),
                        ("fields", "nextPageToken, files(id, name)"),
                        ("pageSize", "1000"),
                        ("spaces", "drive"),
                    ];
                    if let Some(token) = page_token {
                        params.push(("pageToken", token));
                    }
                    let res = client
                        .get(DRIVE_FILES_URL)
                        .bearer_auth(access_token)
                        .query(&params)
                        .send()
                        .map_err(|e| format!("Google Drive list request failed: {}", e))?;
                    if !res.status().is_success() {
                        return Err(http_error("Failed to list Google Drive files", res));
                    }
                    let page: DriveFileListPage = res
                        .json()
                        .map_err(|e| format!("Failed to parse Google Drive file list: {}", e))?;
                    Ok((
                        page.files.into_iter().map(|f| (f.id, f.name)).collect(),
                        page.next_page_token,
                    ))
                },
                |err| Self::is_retryable_cloud_error(err),
            )
        })
    }

    /// Lists all (non-trashed) children of a folder, optionally narrowed by an extra `q` clause.
    pub fn list_children(
        access_token: &str,
        parent_id: &str,
        extra_query: Option<&str>,
    ) -> Result<Vec<(String, String)>, String> {
        let mut query = format!(
            "'{}' in parents and trashed = false",
            escape_drive_q(parent_id)
        );
        if let Some(extra) = extra_query {
            query.push_str(" and ");
            query.push_str(extra);
        }
        Self::drive_list(access_token, &query)
    }

    /// Finds the "Secure Backup Vault" folder, if it exists.
    pub fn find_vault_id(access_token: &str) -> Result<Option<String>, String> {
        let query = format!(
            "name = '{}' and mimeType = '{}' and trashed = false",
            escape_drive_q(VAULT_FOLDER_NAME),
            FOLDER_MIME
        );
        Ok(Self::drive_list(access_token, &query)?
            .into_iter()
            .next()
            .map(|(id, _)| id))
    }

    /// Finds a snapshot's folder inside the vault, if it exists.
    pub fn find_snapshot_folder_id(
        access_token: &str,
        vault_id: &str,
        snapshot_id: &str,
    ) -> Result<Option<String>, String> {
        let extra = format!(
            "name = '{}' and mimeType = '{}'",
            escape_drive_q(snapshot_id),
            FOLDER_MIME
        );
        Ok(Self::list_children(access_token, vault_id, Some(&extra))?
            .into_iter()
            .next()
            .map(|(id, _)| id))
    }

    /// Finds an existing folder by name inside a parent folder, or creates it.
    /// Lookup errors (expired token, permissions) are returned rather than creating duplicates.
    pub fn find_or_create_folder(
        access_token: &str,
        folder_name: &str,
        parent_id: Option<&str>,
    ) -> Result<String, String> {
        let mut query = format!(
            "name = '{}' and mimeType = '{}' and trashed = false",
            escape_drive_q(folder_name),
            FOLDER_MIME
        );
        if let Some(pid) = parent_id {
            query.push_str(&format!(" and '{}' in parents", escape_drive_q(pid)));
        }
        if let Some((id, _)) = Self::drive_list(access_token, &query)?.into_iter().next() {
            return Ok(id);
        }

        #[derive(Serialize)]
        struct CreateFolderReq<'a> {
            name: &'a str,
            #[serde(rename = "mimeType")]
            mime_type: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            parents: Option<Vec<&'a str>>,
        }
        #[derive(Deserialize)]
        struct CreatedItem {
            id: String,
        }

        let client = http_client(Some(Duration::from_secs(30)))?;
        let body = CreateFolderReq {
            name: folder_name,
            mime_type: FOLDER_MIME,
            parents: parent_id.map(|p| vec![p]),
        };
        let res = client
            .post(DRIVE_FILES_URL)
            .bearer_auth(access_token)
            .json(&body)
            .send()
            .map_err(|e| format!("Create folder request failed: {}", e))?;
        if !res.status().is_success() {
            return Err(http_error(
                &format!("Failed to create folder '{}'", folder_name),
                res,
            ));
        }
        let created: CreatedItem = res
            .json()
            .map_err(|e| format!("Failed to parse created folder response: {}", e))?;
        Ok(created.id)
    }

    /// Checks whether an error message represents a transient, retryable Google Drive error.
    pub fn is_retryable_cloud_error(err_str: &str) -> bool {
        let lower = err_str.to_lowercase();
        if lower.contains("timed out")
            || lower.contains("connection refused")
            || lower.contains("connection reset")
            || lower.contains("connection closed")
            || lower.contains("broken pipe")
            || lower.contains("network unreachable")
            || lower.contains("dns error")
            || lower.contains("ratelimitexceeded")
            || lower.contains("userratelimitexceeded")
        {
            return true;
        }

        // Status codes are formatted as "(429)" by `http_error`.
        for code in [408, 429, 500, 502, 503, 504] {
            if lower.contains(&format!("({})", code))
                || lower.contains(&format!("status {}", code))
                || lower.contains(&format!("code {}", code))
            {
                return true;
            }
        }

        false
    }

    /// Uploads one file into `parent_id`. Small payloads use a multipart request; files
    /// larger than 5 MB use a resumable session sent in 8 MB chunks, so memory use stays flat.
    /// The uploaded size is verified afterwards (verification failures never re-upload).
    pub fn upload_file(
        access_token: &str,
        parent_id: &str,
        file_name: &str,
        source: UploadSource<'_>,
        mime_type: &str,
    ) -> Result<String, String> {
        let (file_id, size) = match source {
            UploadSource::Bytes(bytes) => (
                Self::upload_multipart(access_token, parent_id, file_name, bytes, mime_type)?,
                bytes.len() as u64,
            ),
            UploadSource::File(path) => {
                let size = std::fs::metadata(path)
                    .map_err(|e| format!("Failed to stat {:?}: {}", path, e))?
                    .len();
                if size <= SIMPLE_UPLOAD_LIMIT {
                    let bytes = std::fs::read(path)
                        .map_err(|e| format!("Failed to read {:?}: {}", path, e))?;
                    (
                        Self::upload_multipart(
                            access_token,
                            parent_id,
                            file_name,
                            &bytes,
                            mime_type,
                        )?,
                        size,
                    )
                } else {
                    (
                        Self::upload_resumable(
                            access_token,
                            parent_id,
                            file_name,
                            path,
                            size,
                            mime_type,
                        )?,
                        size,
                    )
                }
            }
        };
        Self::verify_remote_file(access_token, &file_id, size)?;
        Ok(file_id)
    }

    fn upload_multipart(
        access_token: &str,
        parent_id: &str,
        file_name: &str,
        file_bytes: &[u8],
        mime_type: &str,
    ) -> Result<String, String> {
        execute_with_retry(
            &RetryConfig::default(),
            "upload_multipart",
            || {
                Self::upload_multipart_once(
                    access_token,
                    parent_id,
                    file_name,
                    file_bytes,
                    mime_type,
                )
            },
            |err| Self::is_retryable_cloud_error(err),
        )
    }

    fn upload_multipart_once(
        access_token: &str,
        parent_id: &str,
        file_name: &str,
        file_bytes: &[u8],
        mime_type: &str,
    ) -> Result<String, String> {
        let client = http_client(Some(Duration::from_secs(120)))?;
        // A random boundary can never collide with file content by accident.
        let boundary = format!("SecureBackupBoundary{}", uuid::Uuid::new_v4().simple());
        let meta_json =
            serde_json::json!({ "name": file_name, "parents": [parent_id] }).to_string();

        let mut body: Vec<u8> = Vec::with_capacity(file_bytes.len() + 512);
        body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
        body.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
        body.extend_from_slice(meta_json.as_bytes());
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
        body.extend_from_slice(format!("Content-Type: {}\r\n\r\n", mime_type).as_bytes());
        body.extend_from_slice(file_bytes);
        body.extend_from_slice(b"\r\n");
        body.extend_from_slice(format!("--{}--\r\n", boundary).as_bytes());

        let res = client
            .post(format!(
                "{}?uploadType=multipart&fields=id",
                DRIVE_UPLOAD_URL
            ))
            .bearer_auth(access_token)
            .header(
                "Content-Type",
                format!("multipart/related; boundary={}", boundary),
            )
            .body(body)
            .send()
            .map_err(|e| format!("Upload request to Drive failed: {}", e))?;

        if !res.status().is_success() {
            return Err(http_error("Drive file upload failed", res));
        }
        let created: CreatedFile = res
            .json()
            .map_err(|e| format!("Failed to parse upload response JSON: {}", e))?;
        Ok(created.id)
    }

    fn upload_resumable(
        access_token: &str,
        parent_id: &str,
        file_name: &str,
        path: &std::path::Path,
        size: u64,
        mime_type: &str,
    ) -> Result<String, String> {
        use std::io::{Seek, SeekFrom};

        let client = http_client(Some(Duration::from_secs(300)))?;
        let meta = serde_json::json!({ "name": file_name, "parents": [parent_id] });

        // 1. Open an upload session.
        let session_url = execute_with_retry(
            &RetryConfig::default(),
            "upload_resumable_init",
            || {
                let res = client
                    .post(format!(
                        "{}?uploadType=resumable&fields=id",
                        DRIVE_UPLOAD_URL
                    ))
                    .bearer_auth(access_token)
                    .header("X-Upload-Content-Type", mime_type)
                    .header("X-Upload-Content-Length", size.to_string())
                    .json(&meta)
                    .send()
                    .map_err(|e| format!("Failed to start resumable upload: {}", e))?;
                if !res.status().is_success() {
                    return Err(http_error("Failed to start resumable upload", res));
                }
                res.headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
                    .ok_or_else(|| "Google Drive did not return an upload session URL.".to_string())
            },
            |err| Self::is_retryable_cloud_error(err),
        )?;

        // 2. Send the file in chunks, resuming from whatever the server confirms.
        let mut file =
            std::fs::File::open(path).map_err(|e| format!("Failed to open {:?}: {}", path, e))?;
        let mut buf = vec![0u8; RESUMABLE_CHUNK_SIZE];
        let mut offset: u64 = 0;
        let retry = RetryConfig::default();
        let mut failures: u32 = 0;

        loop {
            let want = std::cmp::min(RESUMABLE_CHUNK_SIZE as u64, size - offset) as usize;
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| format!("Failed to seek {:?}: {}", path, e))?;
            let n = crate::encryption::read_full(&mut file, &mut buf[..want])
                .map_err(|e| format!("Failed to read {:?}: {}", path, e))?;
            if n != want {
                return Err(format!("{:?} changed size during upload.", path));
            }
            let end = offset + n as u64 - 1;

            let attempt = client
                .put(&session_url)
                .header(
                    "Content-Range",
                    format!("bytes {}-{}/{}", offset, end, size),
                )
                .body(buf[..n].to_vec())
                .send();

            let outcome = match attempt {
                Ok(res) => Self::interpret_resumable_response(res)?,
                Err(e) => ResumableStatus::Interrupted(format!("Chunk upload failed: {}", e)),
            };

            match outcome {
                ResumableStatus::Done(id) => return Ok(id),
                ResumableStatus::Incomplete(next) => {
                    offset = next;
                    failures = 0;
                }
                ResumableStatus::Interrupted(err) => {
                    failures += 1;
                    if failures >= retry.max_attempts + 2 {
                        return Err(err);
                    }
                    std::thread::sleep(retry.delay_for_attempt(failures - 1));
                    // Ask the server how much it actually received, then resume from there.
                    let status = client
                        .put(&session_url)
                        .header("Content-Range", format!("bytes */{}", size))
                        .header("Content-Length", "0")
                        .send();
                    if let Ok(res) = status {
                        match Self::interpret_resumable_response(res)? {
                            ResumableStatus::Done(id) => return Ok(id),
                            ResumableStatus::Incomplete(next) => offset = next,
                            ResumableStatus::Interrupted(_) => {}
                        }
                    }
                }
            }
        }
    }

    fn interpret_resumable_response(
        res: reqwest::blocking::Response,
    ) -> Result<ResumableStatus, String> {
        let code = res.status().as_u16();
        if res.status().is_success() {
            let created: CreatedFile = res
                .json()
                .map_err(|e| format!("Failed to parse upload response JSON: {}", e))?;
            return Ok(ResumableStatus::Done(created.id));
        }
        if code == 308 {
            let next = res
                .headers()
                .get(reqwest::header::RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_range_end)
                .map(|end| end + 1)
                .unwrap_or(0);
            return Ok(ResumableStatus::Incomplete(next));
        }
        if code == 404 || code == 410 {
            return Err(
                "The Google Drive upload session expired. Please run sync again.".to_string(),
            );
        }
        let err = http_error("Chunk upload failed", res);
        if Self::is_retryable_cloud_error(&err) {
            Ok(ResumableStatus::Interrupted(err))
        } else {
            Err(err)
        }
    }

    /// Verifies that a file uploaded to Google Drive exists and its byte size matches the local payload.
    pub fn verify_remote_file(
        access_token: &str,
        file_id: &str,
        expected_size: u64,
    ) -> Result<bool, String> {
        execute_with_retry(
            &RetryConfig::default(),
            "verify_remote_file",
            || Self::verify_remote_file_inner(access_token, file_id, expected_size),
            |err| Self::is_retryable_cloud_error(err),
        )
    }

    fn verify_remote_file_inner(
        access_token: &str,
        file_id: &str,
        expected_size: u64,
    ) -> Result<bool, String> {
        #[derive(Deserialize)]
        struct SizeRes {
            size: Option<String>,
        }
        let client = http_client(Some(Duration::from_secs(30)))?;
        let res = client
            .get(format!(
                "{}/{}",
                DRIVE_FILES_URL,
                urlencode_path_segment(file_id)
            ))
            .bearer_auth(access_token)
            .query(&[("fields", "id,size")])
            .send()
            .map_err(|e| format!("Verification request failed: {}", e))?;
        if !res.status().is_success() {
            return Err(http_error("Remote file verification failed", res));
        }
        let meta: SizeRes = res
            .json()
            .map_err(|e| format!("Failed to parse verification response: {}", e))?;
        let actual: u64 = meta.size.as_deref().unwrap_or("0").parse().unwrap_or(0);
        if actual != expected_size {
            return Err(format!(
                "Uploaded file size mismatch: expected {} bytes, Google Drive reports {} bytes.",
                expected_size, actual
            ));
        }
        Ok(true)
    }

    /// Extracts a UTC timestamp from snapshot IDs of the form `YYYYMMDD_HHMMSS_...`.
    pub fn parse_timestamp_from_snapshot_id(snapshot_id: &str) -> Option<String> {
        if snapshot_id.len() >= 15 && snapshot_id.is_char_boundary(15) {
            if let Ok(ndt) =
                chrono::NaiveDateTime::parse_from_str(&snapshot_id[..15], "%Y%m%d_%H%M%S")
            {
                return Some(
                    chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(ndt, chrono::Utc)
                        .to_rfc3339(),
                );
            }
        }
        None
    }

    /// Downloads a (small) file fully into memory. Used for manifests.
    pub fn download_file_bytes(access_token: &str, file_id: &str) -> Result<Vec<u8>, String> {
        execute_with_retry(
            &RetryConfig::default(),
            "download_file_bytes",
            || {
                let client = http_client(Some(Duration::from_secs(120)))?;
                let res = client
                    .get(format!(
                        "{}/{}?alt=media",
                        DRIVE_FILES_URL,
                        urlencode_path_segment(file_id)
                    ))
                    .bearer_auth(access_token)
                    .send()
                    .map_err(|e| format!("Download file request failed: {}", e))?;
                if !res.status().is_success() {
                    return Err(http_error("Failed to download remote file", res));
                }
                res.bytes()
                    .map(|b| b.to_vec())
                    .map_err(|e| format!("Failed to read downloaded file bytes: {}", e))
            },
            |err| Self::is_retryable_cloud_error(err),
        )
    }

    /// Streams a remote file to `dest` on disk without buffering it in memory.
    pub fn download_file_to_path(
        access_token: &str,
        file_id: &str,
        dest: &std::path::Path,
    ) -> Result<u64, String> {
        execute_with_retry(
            &RetryConfig::default(),
            "download_file_to_path",
            || {
                let client = http_client(Some(Duration::from_secs(4 * 60 * 60)))?;
                let mut res = client
                    .get(format!(
                        "{}/{}?alt=media",
                        DRIVE_FILES_URL,
                        urlencode_path_segment(file_id)
                    ))
                    .bearer_auth(access_token)
                    .send()
                    .map_err(|e| format!("Download file request failed: {}", e))?;
                if !res.status().is_success() {
                    return Err(http_error("Failed to download remote file", res));
                }
                let file = std::fs::File::create(dest)
                    .map_err(|e| format!("Failed to create {:?}: {}", dest, e))?;
                let mut writer = std::io::BufWriter::new(file);
                let n = res
                    .copy_to(&mut writer)
                    .map_err(|e| format!("Download interrupted: {}", e))?;
                std::io::Write::flush(&mut writer)
                    .map_err(|e| format!("Failed to write {:?}: {}", dest, e))?;
                Ok(n)
            },
            |err| Self::is_retryable_cloud_error(err),
        )
    }

    /// Deletes a Drive file this app created. A file that is already gone counts as success.
    pub fn delete_file(access_token: &str, file_id: &str) -> Result<(), String> {
        let client = http_client(Some(Duration::from_secs(30)))?;
        let res = client
            .delete(format!(
                "{}/{}",
                DRIVE_FILES_URL,
                urlencode_path_segment(file_id)
            ))
            .bearer_auth(access_token)
            .send()
            .map_err(|e| format!("Delete request failed: {}", e))?;
        if res.status().is_success() || res.status().as_u16() == 404 {
            Ok(())
        } else {
            Err(http_error("Failed to delete remote file", res))
        }
    }
}

enum ResumableStatus {
    Done(String),
    Incomplete(u64),
    Interrupted(String),
}

/// Parses the end offset from a resumable-upload `Range: bytes=0-N` header.
pub fn parse_range_end(header: &str) -> Option<u64> {
    header
        .trim()
        .strip_prefix("bytes=")?
        .split('-')
        .nth(1)?
        .trim()
        .parse()
        .ok()
}

fn urlencode_path_segment(segment: &str) -> String {
    url::form_urlencoded::byte_serialize(segment.as_bytes()).collect()
}

/// Returns true for a single, non-traversing path component (used for legacy stored names).
fn is_safe_single_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Joins a manifest relative path onto `base`, refusing absolute paths and `..` components.
fn safe_join(base: &std::path::Path, relative: &str) -> Option<std::path::PathBuf> {
    let mut out = base.to_path_buf();
    let mut any = false;
    for part in relative.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains(':') || part.contains('\0') {
            return None;
        }
        out.push(part);
        any = true;
    }
    if relative.starts_with('/') || relative.starts_with('\\') || !any {
        return None;
    }
    Some(out)
}

impl CloudProvider for GoogleDriveProvider {
    fn provider_type(&self) -> CloudProviderType {
        CloudProviderType::GoogleDrive
    }

    fn get_status(&self, conn: &Connection) -> Result<CloudConnectionStatus, String> {
        let access_token = get_setting(conn, GDRIVE_SETTING_ACCESS_TOKEN)?;
        let email = get_setting(conn, GDRIVE_SETTING_USER_EMAIL)?;

        let is_connected = access_token.is_some();

        Ok(CloudConnectionStatus {
            provider_type: CloudProviderType::GoogleDrive,
            name: CloudProviderType::GoogleDrive.display_name().to_string(),
            is_connected,
            is_supported: true,
            account_email: if is_connected { email } else { None },
            storage_used_bytes: None,
            storage_total_bytes: Some(15 * 1024 * 1024 * 1024),
        })
    }

    fn disconnect(&self, conn: &Connection) -> Result<(), String> {
        delete_setting(conn, GDRIVE_SETTING_ACCESS_TOKEN)?;
        delete_setting(conn, GDRIVE_SETTING_REFRESH_TOKEN)?;
        delete_setting(conn, GDRIVE_SETTING_TOKEN_EXPIRES_AT)?;
        delete_setting(conn, GDRIVE_SETTING_USER_EMAIL)?;
        Ok(())
    }

    fn upload_snapshot(
        &self,
        conn: &Connection,
        snapshot_id: &str,
    ) -> Result<super::UploadSummary, String> {
        crate::security::validate_snapshot_id(snapshot_id)?;

        // 1. Locate local snapshot folder and its manifest
        let snapshot_dir = crate::backup::get_backups_dir().join(snapshot_id);
        if !snapshot_dir.is_dir() {
            return Err(format!(
                "Snapshot '{}' does not exist in local storage, so it cannot be uploaded.",
                snapshot_id
            ));
        }
        let enc_manifest_path = snapshot_dir.join("manifest.json.enc");
        let manifest_path = snapshot_dir.join("manifest.json");
        let is_encrypted = enc_manifest_path.exists();
        if !is_encrypted && !manifest_path.exists() {
            return Err(format!("Snapshot '{}' has no manifest.", snapshot_id));
        }

        // 2. Files from the catalog
        let file_records = crate::db::get_snapshot_files(conn, snapshot_id)?;
        let catalog_has_snapshot = conn
            .query_row(
                "SELECT 1 FROM snapshots WHERE id = ?1",
                rusqlite::params![snapshot_id],
                |_| Ok(()),
            )
            .is_ok();
        if !catalog_has_snapshot {
            return Err(format!(
                "Snapshot '{}' is not in the local catalog, so its file list is unknown.",
                snapshot_id
            ));
        }

        let mut access_token = Self::get_valid_access_token(conn)?;

        // 3. Vault + snapshot folders, and what is already there (resume after partial syncs)
        let vault_id = Self::find_or_create_folder(&access_token, VAULT_FOLDER_NAME, None)?;
        let snapshot_folder_id =
            Self::find_or_create_folder(&access_token, snapshot_id, Some(&vault_id))?;
        let existing = Self::list_children(&access_token, &snapshot_folder_id, None)?;
        let existing_names: std::collections::HashMap<String, String> = existing
            .iter()
            .map(|(id, name)| (name.clone(), id.clone()))
            .collect();

        let data_dir = snapshot_dir.join("data");
        let mut files_uploaded = 0usize;
        let mut total_bytes_uploaded = 0u64;
        let mut failures: Vec<String> = Vec::new();
        let mut cloud_names: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();

        for file in &file_records {
            // Where the payload lives locally, and the opaque name it gets in Drive.
            let (local_path, cloud_name) = if is_encrypted {
                if !is_safe_single_component(&file.stored_filename) {
                    failures.push(format!(
                        "{}: invalid stored file name in catalog",
                        file.relative_path
                    ));
                    continue;
                }
                (
                    data_dir.join(&file.stored_filename),
                    file.stored_filename.clone(),
                )
            } else {
                match safe_join(&data_dir, &file.relative_path) {
                    Some(p) => (p, plaintext_cloud_name(&file.relative_path)),
                    None => {
                        failures.push(format!("{}: unsafe path in catalog", file.relative_path));
                        continue;
                    }
                }
            };
            cloud_names.insert(file.relative_path.clone(), cloud_name.clone());

            if let Some(remote_id) = existing_names.get(&cloud_name) {
                if !file.cloud_synced {
                    crate::db::mark_file_synced(conn, snapshot_id, &file.relative_path, remote_id)?;
                }
                files_uploaded += 1;
                total_bytes_uploaded += std::fs::metadata(&local_path)
                    .map(|m| m.len())
                    .unwrap_or(file.size_bytes);
                continue;
            }

            if !local_path.is_file() {
                failures.push(format!(
                    "{}: local backup copy is missing",
                    file.relative_path
                ));
                continue;
            }

            // Refreshes the token when it is close to expiry, so long syncs keep working.
            access_token = Self::get_valid_access_token(conn)?;
            match Self::upload_file(
                &access_token,
                &snapshot_folder_id,
                &cloud_name,
                UploadSource::File(&local_path),
                "application/octet-stream",
            ) {
                Ok(remote_id) => {
                    crate::db::mark_file_synced(
                        conn,
                        snapshot_id,
                        &file.relative_path,
                        &remote_id,
                    )?;
                    files_uploaded += 1;
                    total_bytes_uploaded +=
                        std::fs::metadata(&local_path).map(|m| m.len()).unwrap_or(0);
                }
                Err(e) => failures.push(format!("{}: {}", file.relative_path, e)),
            }
        }

        if !failures.is_empty() {
            let mut msg = format!(
                "Uploaded {} of {} files to Google Drive; {} failed. The snapshot is NOT marked as synced. Run sync again to retry.",
                files_uploaded,
                file_records.len(),
                failures.len()
            );
            for f in failures.iter().take(10) {
                msg.push_str("\n• ");
                msg.push_str(f);
            }
            if failures.len() > 10 {
                msg.push_str(&format!("\n• …and {} more", failures.len() - 10));
            }
            return Err(msg);
        }

        // 4. Upload the manifest last, so a cloud snapshot is only restorable once complete.
        access_token = Self::get_valid_access_token(conn)?;
        let (manifest_name, manifest_bytes, mime) = if is_encrypted {
            let bytes = std::fs::read(&enc_manifest_path).map_err(|e| {
                format!(
                    "Failed to read encrypted manifest {:?}: {}",
                    enc_manifest_path, e
                )
            })?;
            ("manifest.json.enc", bytes, "application/octet-stream")
        } else {
            let raw = std::fs::read(&manifest_path)
                .map_err(|e| format!("Failed to read manifest {:?}: {}", manifest_path, e))?;
            let mut manifest: crate::models::BackupManifest = serde_json::from_slice(&raw)
                .map_err(|e| format!("Failed to parse manifest: {}", e))?;
            for f in &mut manifest.files {
                f.stored_filename = Some(
                    cloud_names
                        .get(&f.relative_path)
                        .cloned()
                        .unwrap_or_else(|| plaintext_cloud_name(&f.relative_path)),
                );
                // The local absolute path is not needed in the cloud copy.
                f.absolute_path = String::new();
            }
            let bytes = serde_json::to_vec_pretty(&manifest)
                .map_err(|e| format!("Failed to serialize manifest: {}", e))?;
            ("manifest.json", bytes, "application/json")
        };

        let new_manifest_id = Self::upload_file(
            &access_token,
            &snapshot_folder_id,
            manifest_name,
            UploadSource::Bytes(&manifest_bytes),
            mime,
        )?;
        // Remove older manifest copies from previous syncs so restores see exactly one.
        for (id, name) in &existing {
            if (name == "manifest.json" || name == "manifest.json.enc") && id != &new_manifest_id {
                let _ = Self::delete_file(&access_token, id);
            }
        }

        // 5. Mark snapshot as cloud synced in SQLite
        crate::db::mark_snapshot_synced(conn, snapshot_id)?;

        Ok(super::UploadSummary {
            snapshot_id: snapshot_id.to_string(),
            provider: "Google Drive".to_string(),
            files_uploaded,
            total_bytes_uploaded,
            vault_folder_id: vault_id,
            snapshot_folder_id,
        })
    }

    fn discover_remote_snapshots(
        &self,
        conn: &Connection,
    ) -> Result<Vec<super::RemoteSnapshotSummary>, String> {
        let access_token = Self::get_valid_access_token(conn)?;

        let vault_id = match Self::find_vault_id(&access_token)? {
            Some(vid) => vid,
            None => return Ok(Vec::new()),
        };

        // List all snapshot subfolders inside the vault
        let snapshot_folders = Self::list_children(
            &access_token,
            &vault_id,
            Some("mimeType = 'application/vnd.google-apps.folder'"),
        )?;

        let mut summaries = Vec::new();

        for (folder_id, folder_name) in snapshot_folders {
            let enc_manifest_files = Self::list_children(
                &access_token,
                &folder_id,
                Some("name = 'manifest.json.enc'"),
            )?;
            let plain_manifest_files = if enc_manifest_files.is_empty() {
                Self::list_children(&access_token, &folder_id, Some("name = 'manifest.json'"))?
            } else {
                Vec::new()
            };

            if let Some((_enc_id, _)) = enc_manifest_files.first() {
                // Encrypted manifest found
                let db_row = conn
                    .query_row(
                        "SELECT id, source_name, created_at, total_files, total_size_bytes, is_encrypted, encryption_algorithm FROM snapshots WHERE id = ?1",
                        rusqlite::params![folder_name],
                        |row| {
                            let is_enc_int: i64 = row.get(5)?;
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, i64>(3)? as usize,
                                row.get::<_, i64>(4)? as u64,
                                is_enc_int != 0,
                                row.get::<_, Option<String>>(6)?,
                            ))
                        },
                    )
                    .ok();

                if let Some((snap_id, src_name, created, files_count, size_bytes, is_enc, algo)) =
                    db_row
                {
                    summaries.push(super::RemoteSnapshotSummary {
                        snapshot_id: snap_id,
                        source_name: src_name,
                        created_at: created,
                        total_files: files_count,
                        total_size_bytes: size_bytes,
                        is_encrypted: is_enc,
                        encryption_algorithm: algo,
                        provider: "Google Drive".to_string(),
                        vault_folder_id: vault_id.clone(),
                        snapshot_folder_id: folder_id,
                        is_imported: true,
                    });
                } else {
                    // Safe presentation for fresh install without guessing sensitive contents
                    let created_at_display = Self::parse_timestamp_from_snapshot_id(&folder_name)
                        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

                    summaries.push(super::RemoteSnapshotSummary {
                        snapshot_id: folder_name.clone(),
                        source_name: "Encrypted Snapshot (metadata locked)".to_string(),
                        created_at: created_at_display,
                        total_files: 0,
                        total_size_bytes: 0,
                        is_encrypted: true,
                        encryption_algorithm: Some("AES-256-GCM / Argon2id".to_string()),
                        provider: "Google Drive".to_string(),
                        vault_folder_id: vault_id.clone(),
                        snapshot_folder_id: folder_id,
                        is_imported: false,
                    });
                }
            } else if let Some((manifest_id, _)) = plain_manifest_files.first() {
                if let Ok(manifest_bytes) = Self::download_file_bytes(&access_token, manifest_id) {
                    if manifest_bytes.starts_with(crate::encryption::MAGIC_HEADER) {
                        let is_imported: bool = conn
                            .query_row(
                                "SELECT 1 FROM snapshots WHERE id = ?1",
                                rusqlite::params![folder_name],
                                |_| Ok(()),
                            )
                            .is_ok();

                        let created_at_display =
                            Self::parse_timestamp_from_snapshot_id(&folder_name)
                                .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

                        summaries.push(super::RemoteSnapshotSummary {
                            snapshot_id: folder_name.clone(),
                            source_name: "Encrypted Snapshot (metadata locked)".to_string(),
                            created_at: created_at_display,
                            total_files: 0,
                            total_size_bytes: 0,
                            is_encrypted: true,
                            encryption_algorithm: Some("AES-256-GCM / Argon2id".to_string()),
                            provider: "Google Drive".to_string(),
                            vault_folder_id: vault_id.clone(),
                            snapshot_folder_id: folder_id,
                            is_imported,
                        });
                    } else if let Ok(manifest) =
                        serde_json::from_slice::<crate::models::BackupManifest>(&manifest_bytes)
                    {
                        let is_imported: bool = conn
                            .query_row(
                                "SELECT 1 FROM snapshots WHERE id = ?1",
                                rusqlite::params![manifest.id],
                                |_| Ok(()),
                            )
                            .is_ok();

                        summaries.push(super::RemoteSnapshotSummary {
                            snapshot_id: manifest.id,
                            source_name: manifest.source_name,
                            created_at: manifest.created_at.to_rfc3339(),
                            total_files: manifest.total_files,
                            total_size_bytes: manifest.total_size_bytes,
                            is_encrypted: manifest.is_encrypted,
                            encryption_algorithm: manifest.encryption_algorithm,
                            provider: "Google Drive".to_string(),
                            vault_folder_id: vault_id.clone(),
                            snapshot_folder_id: folder_id,
                            is_imported,
                        });
                    }
                }
            }
        }

        summaries.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(summaries)
    }

    fn rebuild_catalog_from_cloud(&self, conn: &mut Connection) -> Result<usize, String> {
        let access_token = Self::get_valid_access_token(conn)?;

        let vault_id = match Self::find_vault_id(&access_token)? {
            Some(vid) => vid,
            None => return Ok(0),
        };

        let snapshot_folders = Self::list_children(
            &access_token,
            &vault_id,
            Some("mimeType = 'application/vnd.google-apps.folder'"),
        )?;

        let mut imported_count = 0;

        for (folder_id, folder_name) in snapshot_folders {
            let enc_manifest_files = Self::list_children(
                &access_token,
                &folder_id,
                Some("name = 'manifest.json.enc'"),
            )?;
            let plain_manifest_files = if enc_manifest_files.is_empty() {
                Self::list_children(&access_token, &folder_id, Some("name = 'manifest.json'"))?
            } else {
                Vec::new()
            };

            if let Some((_enc_id, _)) = enc_manifest_files.first() {
                let exists: bool = conn
                    .query_row(
                        "SELECT 1 FROM snapshots WHERE id = ?1",
                        rusqlite::params![folder_name],
                        |_| Ok(()),
                    )
                    .is_ok();

                if exists {
                    crate::db::mark_snapshot_synced(conn, &folder_name)?;
                } else {
                    let created_at_str = chrono::Utc::now().to_rfc3339();
                    conn.execute(
                        r#"
                        INSERT INTO snapshots (
                            id, source_path, source_name, created_at,
                            total_files, total_size_bytes, is_encrypted,
                            encryption_algorithm, salt_hex, status, cloud_synced
                        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1)
                        "#,
                        rusqlite::params![
                            folder_name,
                            "",
                            "Encrypted Snapshot (metadata locked)",
                            created_at_str,
                            0i64,
                            0i64,
                            1i64,
                            "AES-256-GCM / Argon2id",
                            Option::<String>::None,
                            "cloud_only",
                        ],
                    )
                    .map_err(|e| format!("Failed to insert cloud snapshot: {}", e))?;
                    imported_count += 1;
                }
            } else if let Some((manifest_id, _)) = plain_manifest_files.first() {
                if let Ok(manifest_bytes) = Self::download_file_bytes(&access_token, manifest_id) {
                    if manifest_bytes.starts_with(crate::encryption::MAGIC_HEADER) {
                        let exists: bool = conn
                            .query_row(
                                "SELECT 1 FROM snapshots WHERE id = ?1",
                                rusqlite::params![folder_name],
                                |_| Ok(()),
                            )
                            .is_ok();

                        if !exists {
                            let created_at_str = chrono::Utc::now().to_rfc3339();
                            conn.execute(
                                r#"
                                INSERT INTO snapshots (
                                    id, source_path, source_name, created_at,
                                    total_files, total_size_bytes, is_encrypted,
                                    encryption_algorithm, salt_hex, status, cloud_synced
                                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1)
                                "#,
                                rusqlite::params![
                                    folder_name,
                                    "",
                                    "Encrypted Snapshot (metadata locked)",
                                    created_at_str,
                                    0i64,
                                    0i64,
                                    1i64,
                                    "AES-256-GCM / Argon2id",
                                    Option::<String>::None,
                                    "cloud_only",
                                ],
                            )
                            .map_err(|e| format!("Failed to insert cloud snapshot: {}", e))?;
                            imported_count += 1;
                        }
                    } else if let Ok(manifest) =
                        serde_json::from_slice::<crate::models::BackupManifest>(&manifest_bytes)
                    {
                        let exists: bool = conn
                            .query_row(
                                "SELECT 1 FROM snapshots WHERE id = ?1",
                                rusqlite::params![manifest.id],
                                |_| Ok(()),
                            )
                            .is_ok();

                        if !exists {
                            crate::db::insert_snapshot(conn, &manifest, "completed")?;
                            crate::db::mark_snapshot_synced(conn, &manifest.id)?;

                            if let Ok(remote_files) =
                                Self::list_children(&access_token, &folder_id, None)
                            {
                                for file in &manifest.files {
                                    let legacy_name = std::path::Path::new(&file.relative_path)
                                        .file_name()
                                        .map(|s| s.to_string_lossy().to_string())
                                        .unwrap_or_default();
                                    let stored_name =
                                        file.stored_filename.clone().unwrap_or(legacy_name);

                                    if let Some((remote_id, _)) =
                                        remote_files.iter().find(|(_, name)| name == &stored_name)
                                    {
                                        let _ = crate::db::mark_file_synced(
                                            conn,
                                            &manifest.id,
                                            &file.relative_path,
                                            remote_id,
                                        );
                                    }
                                }
                            }

                            imported_count += 1;
                        }
                    }
                }
            }
        }

        Ok(imported_count)
    }
}

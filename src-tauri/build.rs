use std::path::Path;

/// Build-time variables that may be supplied through a git-ignored `src-tauri/.env` file.
/// Values already present in the real build environment (e.g. CI secrets) take precedence.
const FORWARDED_VARS: &[&str] = &["SB_GDRIVE_CLIENT_ID", "SB_GDRIVE_CLIENT_SECRET"];

fn main() {
    println!("cargo:rerun-if-changed=.env");
    for var in FORWARDED_VARS {
        println!("cargo:rerun-if-env-changed={}", var);
    }

    let env_path = Path::new(".env");
    if let Ok(contents) = std::fs::read_to_string(env_path) {
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").unwrap_or(line);
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            let value = value.trim().trim_matches('"').trim_matches('\'');
            if FORWARDED_VARS.contains(&key) && std::env::var_os(key).is_none() && !value.is_empty()
            {
                println!("cargo:rustc-env={}={}", key, value);
            }
        }
    }

    tauri_build::build()
}

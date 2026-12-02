#[cfg(unix)]
use std::fs;
use std::io;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Restricts an application-owned directory to its owner on Unix systems.
///
/// On Windows, this function currently leaves the existing Windows ACLs
/// unchanged because POSIX permission modes do not apply there.
pub fn protect_directory<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = path.as_ref();

    #[cfg(unix)]
    {
        let permissions = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, permissions)?;
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}

/// Restricts an application-owned file to its owner on Unix systems.
///
/// On Windows, this function leaves the existing Windows ACLs unchanged
/// because POSIX permission modes do not apply there.
pub fn protect_file<P: AsRef<Path>>(path: P) -> io::Result<()> {
    let path = path.as_ref();

    #[cfg(unix)]
    {
        let permissions = fs::Permissions::from_mode(0o600);
        fs::set_permissions(path, permissions)?;
    }

    #[cfg(not(unix))]
    {
        let _ = path;
    }

    Ok(())
}
/// Validates a snapshot ID before it is joined onto the backups directory.
///
/// A snapshot ID is a single path component: it may contain letters, digits, spaces and
/// punctuation such as `-`, `_` and `.` (legacy IDs embed the source folder name, e.g.
/// `20250101_120000_my..notes`), but never a path separator, a drive/stream colon, a NUL or
/// control character, or be exactly `.` / `..`.
pub fn validate_snapshot_id(id: &str) -> Result<(), String> {
    if id.trim().is_empty() {
        return Err("Snapshot ID is required.".to_string());
    }
    if id.len() > 255 {
        return Err("Snapshot ID is too long.".to_string());
    }
    if id == "." || id == ".." {
        return Err("Invalid snapshot ID.".to_string());
    }
    if id
        .chars()
        .any(|c| c == '/' || c == '\\' || c == ':' || c.is_control())
    {
        return Err(
            "Invalid snapshot ID format: path separators and special characters are not permitted."
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;

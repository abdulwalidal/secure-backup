use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroize;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const MAGIC_HEADER: &[u8; 8] = b"SECBKP01";

/// Generates a cryptographically secure random 16-byte salt using the OS RNG.
pub fn generate_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Generates a cryptographically secure random 12-byte nonce for AES-GCM.
pub fn generate_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Derives a 256-bit encryption key from a passphrase and a salt using Argon2id.
pub fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    let params = Params::new(
        19 * 1024, // 19 MiB memory cost
        2,         // 2 iterations
        1,         // 1 degree of parallelism
        Some(32),  // 32-byte (256-bit) output
    )
    .map_err(|e| format!("Argon2 params error: {}", e))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    if let Err(e) = argon2.hash_password_into(password.as_bytes(), salt, &mut key) {
        key.zeroize();
        return Err(format!("Key derivation error: {}", e));
    }

    Ok(key)
}

/// Encrypts in-memory bytes with AES-256-GCM.
pub fn encrypt_bytes(data: &[u8], key: &[u8; 32]) -> Result<(Vec<u8>, [u8; NONCE_LEN]), String> {
    let nonce_bytes = generate_nonce();
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Failed to initialize cipher: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, data)
        .map_err(|e| format!("Encryption error: {}", e))?;

    Ok((ciphertext, nonce_bytes))
}

/// Decrypts in-memory ciphertext with AES-256-GCM.
pub fn decrypt_bytes(
    ciphertext: &[u8],
    nonce_bytes: &[u8; NONCE_LEN],
    key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| format!("Failed to initialize cipher: {}", e))?;
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher.decrypt(nonce, ciphertext).map_err(|_| {
        "Decryption failed: invalid passphrase or corrupted/tampered data.".to_string()
    })?;

    Ok(plaintext)
}

/// Encrypts a source file into a destination file with the binary format:
/// [ MAGIC (8B) | SALT (16B) | NONCE (12B) | CIPHERTEXT + TAG ]
pub fn encrypt_file<P: AsRef<Path>, Q: AsRef<Path>>(
    src: P,
    dest: Q,
    key: &[u8; 32],
    salt: &[u8; SALT_LEN],
) -> io::Result<()> {
    let mut file = File::open(src)?;
    let mut plaintext = Vec::new();
    file.read_to_end(&mut plaintext)?;

    let encrypt_res = encrypt_bytes(&plaintext, key);
    plaintext.zeroize();
    let (ciphertext, nonce) = encrypt_res.map_err(io::Error::other)?;

    let mut out = File::create(dest)?;
    out.write_all(MAGIC_HEADER)?;
    out.write_all(salt)?;
    out.write_all(&nonce)?;
    out.write_all(&ciphertext)?;

    Ok(())
}

/// Encrypts an arbitrary byte payload using the SECBKP01 binary format:
/// [ MAGIC (8B: b"SECBKP01") | SALT (16B) | NONCE (12B) | CIPHERTEXT + 16B GCM TAG ]
pub fn encrypt_archive_payload(
    data: &[u8],
    key: &[u8; 32],
    salt: &[u8; SALT_LEN],
) -> Result<Vec<u8>, String> {
    let (ciphertext, nonce) = encrypt_bytes(data, key)?;
    let mut out = Vec::with_capacity(MAGIC_HEADER.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC_HEADER);
    out.extend_from_slice(salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Encrypts an arbitrary byte payload with SECBKP01 using a freshly generated salt and key derived from passphrase.
pub fn encrypt_archive_payload_with_passphrase(
    data: &[u8],
    password: &str,
) -> Result<Vec<u8>, String> {
    let salt = generate_salt();
    let mut key = derive_key(password, &salt)?;
    let result = encrypt_archive_payload(data, &key, &salt);
    key.zeroize();
    result
}

/// Decrypts the raw byte payload of a SECBKP01 encrypted archive.
pub fn decrypt_archive_payload(buffer: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let header_len = MAGIC_HEADER.len() + SALT_LEN + NONCE_LEN;
    if buffer.len() < header_len {
        return Err("File is too small to be a valid Secure Backup encrypted archive.".to_string());
    }

    if &buffer[..8] != MAGIC_HEADER {
        return Err("Invalid file format: missing Secure Backup magic header.".to_string());
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&buffer[8..24]);

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&buffer[24..36]);

    let ciphertext = &buffer[36..];

    let mut key = derive_key(password, &salt)?;
    let result = decrypt_bytes(ciphertext, &nonce, &key);
    key.zeroize();
    result
}

/// Extracts the 16-byte Argon2id salt from a SECBKP01 encrypted archive header.
pub fn extract_salt_from_archive(buffer: &[u8]) -> Result<[u8; SALT_LEN], String> {
    let header_len = MAGIC_HEADER.len() + SALT_LEN + NONCE_LEN;
    if buffer.len() < header_len {
        return Err("File is too small to be a valid Secure Backup encrypted archive.".to_string());
    }
    if &buffer[..8] != MAGIC_HEADER {
        return Err("Invalid file format: missing Secure Backup magic header.".to_string());
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&buffer[8..24]);
    Ok(salt)
}

/// Decrypts a SECBKP01 archive payload using an already-derived AES-256 key.
pub fn decrypt_archive_payload_with_key(buffer: &[u8], key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let header_len = MAGIC_HEADER.len() + SALT_LEN + NONCE_LEN;
    if buffer.len() < header_len {
        return Err("File is too small to be a valid Secure Backup encrypted archive.".to_string());
    }

    if &buffer[..8] != MAGIC_HEADER {
        return Err("Invalid file format: missing Secure Backup magic header.".to_string());
    }

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&buffer[24..36]);

    let ciphertext = &buffer[36..];
    decrypt_bytes(ciphertext, &nonce, key)
}

/// Decrypts an encrypted file produced by `encrypt_file` using the provided passphrase.
pub fn decrypt_file<P: AsRef<Path>, Q: AsRef<Path>>(
    src: P,
    dest: Q,
    password: &str,
) -> io::Result<()> {
    let mut file = File::open(src)?;
    let mut magic = [0u8; 8];
    let n = read_full(&mut file, &mut magic)?;
    if detect_format(&magic[..n]) == PayloadFormat::V2 {
        let mut reader = io::BufReader::new(io::Cursor::new(magic).chain(file));
        let header = read_v2_header(&mut reader)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let mut key = derive_key(password, &header.argon_salt)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let dest = dest.as_ref();
        let res = (|| -> io::Result<()> {
            let mut out = io::BufWriter::new(File::create(dest)?);
            decrypt_stream_v2(&mut reader, &mut out, &header, &key)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(())
        })();
        key.zeroize();
        if res.is_err() {
            let _ = std::fs::remove_file(dest);
        }
        return res;
    }

    let mut buffer = magic[..n].to_vec();
    file.read_to_end(&mut buffer)?;

    let mut plaintext = decrypt_archive_payload(&buffer, password)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let res = (|| -> io::Result<()> {
        let mut out = File::create(dest)?;
        out.write_all(&plaintext)?;
        Ok(())
    })();

    plaintext.zeroize();
    res
}

// ---------------------------------------------------------------------------
// SECBKP02: chunked streaming format for file payloads
// ---------------------------------------------------------------------------
//
// [ MAGIC "SECBKP02" (8) | ARGON_SALT (16) | FILE_SALT (16) | NONCE_PREFIX (7) | CHUNK_SIZE u32 LE (4) ]
// followed by ceil(len / CHUNK_SIZE) chunks (at least one), each `ciphertext || 16-byte GCM tag`.
//
// * The Argon2id master key (shared by every file in a snapshot) is never used directly: each
//   file gets a subkey SHA-256("SECBKP02 file key" || master_key || FILE_SALT), so the random
//   7-byte nonce prefixes of different files can never collide under the same key.
// * Chunks use the STREAM construction (aead::stream::EncryptorBE32): nonce = prefix ||
//   32-bit big-endian counter || last-chunk flag. Reordering, dropping, duplicating or
//   truncating chunks makes authentication fail.
// * The whole header is passed as associated data on every chunk, binding it to the content.
// * Memory use is bounded by CHUNK_SIZE regardless of file size.

pub const MAGIC_HEADER_V2: &[u8; 8] = b"SECBKP02";
pub const FILE_SALT_LEN: usize = 16;
pub const STREAM_NONCE_PREFIX_LEN: usize = 7;
pub const V2_HEADER_LEN: usize = 8 + SALT_LEN + FILE_SALT_LEN + STREAM_NONCE_PREFIX_LEN + 4;
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
const MIN_CHUNK_SIZE: u32 = 16;
const MAX_CHUNK_SIZE: u32 = 64 * 1024 * 1024;
const TAG_LEN: usize = 16;

/// Parsed SECBKP02 header.
#[derive(Debug, Clone)]
pub struct V2Header {
    pub raw: [u8; V2_HEADER_LEN],
    pub argon_salt: [u8; SALT_LEN],
    pub file_salt: [u8; FILE_SALT_LEN],
    pub nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    pub chunk_size: u32,
}

/// Result of streaming a payload: plaintext SHA-256 (lowercase hex) and plaintext length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDigest {
    pub sha256_hex: String,
    pub plaintext_len: u64,
}

/// Which on-disk format a stored payload uses, detected from its first 8 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadFormat {
    V1,
    V2,
    Unknown,
}

pub fn detect_format(prefix: &[u8]) -> PayloadFormat {
    if prefix.starts_with(MAGIC_HEADER_V2) {
        PayloadFormat::V2
    } else if prefix.starts_with(MAGIC_HEADER) {
        PayloadFormat::V1
    } else {
        PayloadFormat::Unknown
    }
}

fn derive_file_subkey(master_key: &[u8; 32], file_salt: &[u8; FILE_SALT_LEN]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"SECBKP02 file key");
    hasher.update(master_key);
    hasher.update(file_salt);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Reads until `buf` is full or EOF; returns the number of bytes read.
pub fn read_full<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn build_v2_header(
    argon_salt: &[u8; SALT_LEN],
    file_salt: &[u8; FILE_SALT_LEN],
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    chunk_size: u32,
) -> [u8; V2_HEADER_LEN] {
    let mut raw = [0u8; V2_HEADER_LEN];
    let mut pos = 0;
    for part in [
        &MAGIC_HEADER_V2[..],
        &argon_salt[..],
        &file_salt[..],
        &nonce_prefix[..],
        &chunk_size.to_le_bytes()[..],
    ] {
        raw[pos..pos + part.len()].copy_from_slice(part);
        pos += part.len();
    }
    raw
}

/// Encrypts `reader` into `writer` using SECBKP02, hashing the plaintext as it streams.
pub fn encrypt_stream_v2<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    master_key: &[u8; 32],
    argon_salt: &[u8; SALT_LEN],
    chunk_size: u32,
) -> Result<StreamDigest, String> {
    use aes_gcm::aead::generic_array::GenericArray;
    use aes_gcm::aead::stream::EncryptorBE32;
    use aes_gcm::aead::Payload;
    use sha2::{Digest, Sha256};

    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(format!("Invalid chunk size {}", chunk_size));
    }

    let mut file_salt = [0u8; FILE_SALT_LEN];
    OsRng.fill_bytes(&mut file_salt);
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    OsRng.fill_bytes(&mut nonce_prefix);
    let header = build_v2_header(argon_salt, &file_salt, &nonce_prefix, chunk_size);

    let mut subkey = derive_file_subkey(master_key, &file_salt);
    let cipher = Aes256Gcm::new_from_slice(&subkey);
    subkey.zeroize();
    let cipher = cipher.map_err(|e| format!("Failed to initialize cipher: {}", e))?;
    let mut encryptor = EncryptorBE32::from_aead(cipher, GenericArray::from_slice(&nonce_prefix));

    writer
        .write_all(&header)
        .map_err(|e| format!("Failed to write encrypted header: {}", e))?;

    let size = chunk_size as usize;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut current = vec![0u8; size];
    let mut next = vec![0u8; size];
    let mut current_len =
        read_full(reader, &mut current).map_err(|e| format!("Failed to read source: {}", e))?;

    let result = loop {
        // Look ahead so the final chunk (possibly full-size or empty) is flagged as last.
        let next_len = if current_len == size {
            match read_full(reader, &mut next) {
                Ok(n) => n,
                Err(e) => break Err(format!("Failed to read source: {}", e)),
            }
        } else {
            0
        };

        hasher.update(&current[..current_len]);
        total += current_len as u64;
        let payload = Payload {
            msg: &current[..current_len],
            aad: &header,
        };

        if next_len == 0 {
            let ct = match encryptor.encrypt_last(payload) {
                Ok(ct) => ct,
                Err(_) => break Err("Encryption error".to_string()),
            };
            if let Err(e) = writer.write_all(&ct) {
                break Err(format!("Failed to write ciphertext: {}", e));
            }
            break Ok(());
        }

        let ct = match encryptor.encrypt_next(payload) {
            Ok(ct) => ct,
            Err(_) => break Err("Encryption error".to_string()),
        };
        if let Err(e) = writer.write_all(&ct) {
            break Err(format!("Failed to write ciphertext: {}", e));
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    };

    current.zeroize();
    next.zeroize();
    result?;
    writer
        .flush()
        .map_err(|e| format!("Failed to flush ciphertext: {}", e))?;

    Ok(StreamDigest {
        sha256_hex: format!("{:x}", hasher.finalize()),
        plaintext_len: total,
    })
}

/// Reads and validates a SECBKP02 header from the start of `reader`.
pub fn read_v2_header<R: Read>(reader: &mut R) -> Result<V2Header, String> {
    let mut raw = [0u8; V2_HEADER_LEN];
    let n = read_full(reader, &mut raw).map_err(|e| format!("Failed to read header: {}", e))?;
    if n < V2_HEADER_LEN {
        return Err("File is too small to be a valid Secure Backup encrypted archive.".to_string());
    }
    if &raw[..8] != MAGIC_HEADER_V2 {
        return Err("Invalid file format: missing SECBKP02 magic header.".to_string());
    }
    let mut argon_salt = [0u8; SALT_LEN];
    argon_salt.copy_from_slice(&raw[8..24]);
    let mut file_salt = [0u8; FILE_SALT_LEN];
    file_salt.copy_from_slice(&raw[24..40]);
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    nonce_prefix.copy_from_slice(&raw[40..47]);
    let mut cs = [0u8; 4];
    cs.copy_from_slice(&raw[47..51]);
    let chunk_size = u32::from_le_bytes(cs);
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err("Invalid file format: corrupted chunk size.".to_string());
    }
    Ok(V2Header {
        raw,
        argon_salt,
        file_salt,
        nonce_prefix,
        chunk_size,
    })
}

/// Decrypts the body that follows a SECBKP02 header (already consumed via `read_v2_header`),
/// streaming plaintext into `writer` and hashing it. Any tampering yields an error; callers
/// must discard whatever was written to `writer` in that case.
pub fn decrypt_stream_v2<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    header: &V2Header,
    master_key: &[u8; 32],
) -> Result<StreamDigest, String> {
    use aes_gcm::aead::generic_array::GenericArray;
    use aes_gcm::aead::stream::DecryptorBE32;
    use aes_gcm::aead::Payload;
    use sha2::{Digest, Sha256};

    const AUTH_ERR: &str = "Decryption failed: invalid passphrase or corrupted/tampered data.";

    let mut subkey = derive_file_subkey(master_key, &header.file_salt);
    let cipher = Aes256Gcm::new_from_slice(&subkey);
    subkey.zeroize();
    let cipher = cipher.map_err(|e| format!("Failed to initialize cipher: {}", e))?;
    let mut decryptor =
        DecryptorBE32::from_aead(cipher, GenericArray::from_slice(&header.nonce_prefix));

    let size = header.chunk_size as usize + TAG_LEN;
    let mut current = vec![0u8; size];
    let mut next = vec![0u8; size];
    let mut current_len =
        read_full(reader, &mut current).map_err(|e| format!("Failed to read payload: {}", e))?;
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;

    loop {
        if current_len < TAG_LEN {
            return Err(AUTH_ERR.to_string());
        }
        let next_len = if current_len == size {
            read_full(reader, &mut next).map_err(|e| format!("Failed to read payload: {}", e))?
        } else {
            0
        };
        let payload = Payload {
            msg: &current[..current_len],
            aad: &header.raw,
        };

        if next_len == 0 {
            let mut pt = decryptor
                .decrypt_last(payload)
                .map_err(|_| AUTH_ERR.to_string())?;
            hasher.update(&pt);
            total += pt.len() as u64;
            let res = writer.write_all(&pt);
            pt.zeroize();
            res.map_err(|e| format!("Failed to write plaintext: {}", e))?;
            break;
        }

        let mut pt = decryptor
            .decrypt_next(payload)
            .map_err(|_| AUTH_ERR.to_string())?;
        hasher.update(&pt);
        total += pt.len() as u64;
        let res = writer.write_all(&pt);
        pt.zeroize();
        res.map_err(|e| format!("Failed to write plaintext: {}", e))?;
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }

    writer
        .flush()
        .map_err(|e| format!("Failed to flush plaintext: {}", e))?;
    Ok(StreamDigest {
        sha256_hex: format!("{:x}", hasher.finalize()),
        plaintext_len: total,
    })
}

/// Encrypts a file on disk into SECBKP02 at `dest`, returning the plaintext digest.
pub fn encrypt_file_v2<P: AsRef<Path>, Q: AsRef<Path>>(
    src: P,
    dest: Q,
    master_key: &[u8; 32],
    argon_salt: &[u8; SALT_LEN],
) -> Result<StreamDigest, String> {
    let mut input = io::BufReader::new(
        File::open(src.as_ref())
            .map_err(|e| format!("Failed to open {:?}: {}", src.as_ref(), e))?,
    );
    let mut output = io::BufWriter::new(
        File::create(dest.as_ref())
            .map_err(|e| format!("Failed to create {:?}: {}", dest.as_ref(), e))?,
    );
    encrypt_stream_v2(
        &mut input,
        &mut output,
        master_key,
        argon_salt,
        DEFAULT_CHUNK_SIZE,
    )
}

#[cfg(test)]
mod tests;

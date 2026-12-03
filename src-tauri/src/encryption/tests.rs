use super::*;
use std::fs;
use zeroize::Zeroize;

#[test]
fn test_zeroize_key_array() {
    let mut key = [0x5au8; 32];
    assert!(key.iter().all(|&b| b == 0x5a));
    key.zeroize();
    assert_eq!(key, [0u8; 32]);
}

#[test]
fn test_derive_key_and_zeroize() {
    let salt = generate_salt();
    let mut key = derive_key("sample-passphrase-to-zeroize", &salt).unwrap();
    assert_ne!(key, [0u8; 32]);
    key.zeroize();
    assert_eq!(key, [0u8; 32]);
}

#[test]
fn test_zeroize_vector_buffer() {
    let mut sensitive_data = vec![0xffu8; 64];
    assert!(sensitive_data.iter().all(|&b| b == 0xff));
    sensitive_data.zeroize();
    assert!(sensitive_data.iter().all(|&b| b == 0));
}

#[test]
fn test_argon2_key_derivation_deterministic() {
    let salt = [42u8; SALT_LEN];
    let key1 = derive_key("correct-horse-battery", &salt).unwrap();
    let key2 = derive_key("correct-horse-battery", &salt).unwrap();
    assert_eq!(key1, key2);

    let key_wrong = derive_key("different-password", &salt).unwrap();
    assert_ne!(key1, key_wrong);
}

#[test]
fn test_aes256_gcm_roundtrip() {
    let salt = generate_salt();
    let key = derive_key("my-secret-vault", &salt).unwrap();
    let original_data = b"Highly confidential backup data. Keep safe.";

    let (ciphertext, nonce) = encrypt_bytes(original_data, &key).unwrap();
    assert_ne!(&ciphertext[..], original_data);

    let decrypted = decrypt_bytes(&ciphertext, &nonce, &key).unwrap();
    assert_eq!(&decrypted[..], original_data);
}

#[test]
fn test_tamper_detection() {
    let salt = generate_salt();
    let key = derive_key("integrity-test-passphrase", &salt).unwrap();
    let original_data = b"Tamper detection verification string.";

    let (mut ciphertext, nonce) = encrypt_bytes(original_data, &key).unwrap();

    // Flip one bit in ciphertext to simulate tampering or corruption
    ciphertext[0] ^= 0x01;

    let result = decrypt_bytes(&ciphertext, &nonce, &key);
    assert!(result.is_err());
}

#[test]
fn test_file_encryption_and_decryption() {
    let tmp = std::env::temp_dir();
    let plain_src = tmp.join("sb_plain_test.txt");
    let enc_dest = tmp.join("sb_test.enc");
    let dec_dest = tmp.join("sb_restored_test.txt");

    let test_content = b"Zero-knowledge encrypted desktop file on Ubuntu Linux!";
    fs::write(&plain_src, test_content).unwrap();

    let salt = generate_salt();
    let key = derive_key("test-password-123", &salt).unwrap();

    // Encrypt file
    encrypt_file(&plain_src, &enc_dest, &key, &salt).unwrap();

    // Ensure encrypted file content is not plaintext
    let enc_bytes = fs::read(&enc_dest).unwrap();
    assert!(!enc_bytes
        .windows(test_content.len())
        .any(|w| w == test_content));

    // Decrypt with correct password
    decrypt_file(&enc_dest, &dec_dest, "test-password-123").unwrap();
    let restored = fs::read(&dec_dest).unwrap();
    assert_eq!(restored, test_content);

    // Decrypt with WRONG password should fail
    let wrong_dest = tmp.join("sb_wrong_test.txt");
    let bad_result = decrypt_file(&enc_dest, &wrong_dest, "wrong-password");
    assert!(bad_result.is_err());

    // Cleanup
    let _ = fs::remove_file(plain_src);
    let _ = fs::remove_file(enc_dest);
    let _ = fs::remove_file(dec_dest);
    let _ = fs::remove_file(wrong_dest);
}

#[test]
fn test_archive_payload_roundtrip_and_structure() {
    let password = "manifest-test-passphrase-2026";
    let original_data = b"{\"snapshot_id\": \"snap_123\", \"files\": [\"a.txt\", \"b.txt\"]}";

    let encrypted = encrypt_archive_payload_with_passphrase(original_data, password)
        .expect("Encryption failed");

    // Verify SECBKP01 structure: 8B magic + 16B salt + 12B nonce + ciphertext + 16B GCM tag
    assert!(encrypted.len() >= 8 + SALT_LEN + NONCE_LEN + 16);
    assert_eq!(&encrypted[..8], MAGIC_HEADER);

    // Verify salt can be extracted
    let salt = extract_salt_from_archive(&encrypted).expect("Salt extraction failed");
    assert_eq!(&salt[..], &encrypted[8..24]);

    // Verify successful decryption with correct passphrase
    let decrypted = decrypt_archive_payload(&encrypted, password).expect("Decryption failed");
    assert_eq!(decrypted, original_data);

    // Verify decryption with wrong passphrase fails
    let wrong_res = decrypt_archive_payload(&encrypted, "wrong-passphrase");
    assert!(wrong_res.is_err());
}

#[test]
fn test_archive_payload_tampering_detection() {
    let password = "tamper-protection-passphrase";
    let original_data = b"Top secret backup manifest payload.";

    let encrypted = encrypt_archive_payload_with_passphrase(original_data, password)
        .expect("Encryption failed");

    // 1. Corrupt magic header
    let mut bad_header = encrypted.clone();
    bad_header[0] = b'X';
    assert!(decrypt_archive_payload(&bad_header, password).is_err());

    // 2. Corrupt salt
    let mut bad_salt = encrypted.clone();
    bad_salt[8] ^= 0xff;
    assert!(decrypt_archive_payload(&bad_salt, password).is_err());

    // 3. Corrupt nonce
    let mut bad_nonce = encrypted.clone();
    bad_nonce[24] ^= 0x55;
    assert!(decrypt_archive_payload(&bad_nonce, password).is_err());

    // 4. Corrupt ciphertext body
    let mut bad_ciphertext = encrypted.clone();
    bad_ciphertext[36] ^= 0xaa;
    assert!(decrypt_archive_payload(&bad_ciphertext, password).is_err());

    // 5. Corrupt GCM authentication tag (last 16 bytes)
    let mut bad_tag = encrypted.clone();
    let last_idx = bad_tag.len() - 1;
    bad_tag[last_idx] ^= 0x01;
    assert!(decrypt_archive_payload(&bad_tag, password).is_err());

    // 6. Truncated payload
    let truncated = &encrypted[..20];
    assert!(decrypt_archive_payload(truncated, password).is_err());
}

// ---- SECBKP02 streaming format ----

type DecryptOutcome = Result<(Vec<u8>, StreamDigest), String>;

fn v2_roundtrip(data: &[u8], chunk: u32) -> (Vec<u8>, DecryptOutcome) {
    let salt = generate_salt();
    let key = derive_key("stream-pass", &salt).unwrap();
    let mut ct = Vec::new();
    let enc = encrypt_stream_v2(&mut &data[..], &mut ct, &key, &salt, chunk).unwrap();
    assert_eq!(enc.plaintext_len, data.len() as u64);
    assert_eq!(enc.sha256_hex, crate::hashing::hash_bytes(data));
    let dec = decrypt_v2_bytes(&ct, &key);
    (ct, dec)
}

fn decrypt_v2_bytes(ct: &[u8], key: &[u8; 32]) -> DecryptOutcome {
    let mut reader = ct;
    let header = read_v2_header(&mut reader)?;
    let mut out = Vec::new();
    let digest = decrypt_stream_v2(&mut reader, &mut out, &header, key)?;
    Ok((out, digest))
}

#[test]
fn test_v2_roundtrip_sizes() {
    // Empty, smaller than a chunk, exactly one chunk, exact multiple, and a partial tail.
    for len in [0usize, 1, 31, 32, 64, 65, 1000] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let (_, dec) = v2_roundtrip(&data, 32);
        let (pt, digest) = dec.unwrap();
        assert_eq!(pt, data, "len {}", len);
        assert_eq!(digest.sha256_hex, crate::hashing::hash_bytes(&data));
    }
}

#[test]
fn test_v2_detects_format() {
    let (ct, _) = v2_roundtrip(b"hello", 32);
    assert_eq!(detect_format(&ct), PayloadFormat::V2);
    assert_eq!(detect_format(b"SECBKP01xxxx"), PayloadFormat::V1);
    assert_eq!(detect_format(b"plain"), PayloadFormat::Unknown);
}

#[test]
fn test_v2_rejects_wrong_key() {
    let salt = generate_salt();
    let key = derive_key("right", &salt).unwrap();
    let mut ct = Vec::new();
    encrypt_stream_v2(&mut &b"secret data"[..], &mut ct, &key, &salt, 32).unwrap();
    let wrong = derive_key("wrong", &salt).unwrap();
    assert!(decrypt_v2_bytes(&ct, &wrong).is_err());
}

#[test]
fn test_v2_rejects_tampering_truncation_and_reordering() {
    let data: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
    let salt = generate_salt();
    let key = derive_key("pw", &salt).unwrap();
    let mut ct = Vec::new();
    encrypt_stream_v2(&mut &data[..], &mut ct, &key, &salt, 32).unwrap();
    let chunk = 32 + 16;

    // Bit flip in a body chunk.
    let mut flipped = ct.clone();
    flipped[V2_HEADER_LEN + 5] ^= 1;
    assert!(decrypt_v2_bytes(&flipped, &key).is_err());

    // Header tamper (header is AAD).
    let mut hdr = ct.clone();
    hdr[45] ^= 1;
    assert!(decrypt_v2_bytes(&hdr, &key).is_err());

    // Truncation at a chunk boundary: drop the final chunk.
    let body_len = ct.len() - V2_HEADER_LEN;
    let full_chunks = body_len / chunk;
    let truncated = &ct[..V2_HEADER_LEN + (full_chunks - 1) * chunk];
    assert!(decrypt_v2_bytes(truncated, &key).is_err());

    // Swap the first two chunks.
    let mut swapped = ct.clone();
    let a = V2_HEADER_LEN;
    let b = a + chunk;
    let first = ct[a..b].to_vec();
    let second = ct[b..b + chunk].to_vec();
    swapped[a..b].copy_from_slice(&second);
    swapped[b..b + chunk].copy_from_slice(&first);
    assert!(decrypt_v2_bytes(&swapped, &key).is_err());

    // Extra trailing data.
    let mut extended = ct.clone();
    extended.extend_from_slice(&[0u8; 16]);
    assert!(decrypt_v2_bytes(&extended, &key).is_err());
}

#[test]
fn test_v2_two_files_same_key_use_distinct_subkeys() {
    let salt = generate_salt();
    let key = derive_key("pw", &salt).unwrap();
    let mut a = Vec::new();
    let mut b = Vec::new();
    encrypt_stream_v2(&mut &b"same"[..], &mut a, &key, &salt, 32).unwrap();
    encrypt_stream_v2(&mut &b"same"[..], &mut b, &key, &salt, 32).unwrap();
    assert_ne!(a, b);
}

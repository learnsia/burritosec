use aes_gcm::{
    aead::{Aead, KeyInit, OsRng},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// Encrypt plaintext using AES-256-GCM with a random nonce.
/// Returns base64-encoded string: base64(nonce || ciphertext || tag)
pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<String, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init failed: {e}"))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("encrypt failed: {e}"))?;

    let mut output = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    Ok(BASE64.encode(&output))
}

/// Decrypt a base64-encoded AES-256-GCM ciphertext (nonce || ciphertext || tag).
pub fn decrypt(key: &[u8; KEY_LEN], encoded: &str) -> Result<Vec<u8>, String> {
    let data = BASE64
        .decode(encoded)
        .map_err(|e| format!("base64 decode failed: {e}"))?;

    if data.len() < NONCE_LEN + TAG_LEN {
        return Err("ciphertext too short".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init failed: {e}"))?;

    let (nonce_bytes, ciphertext) = data.split_at(NONCE_LEN);
    let nonce = Nonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| format!("decrypt failed: {e}"))
}

/// Compute HMAC-SHA256 of data using key, returned as hex string.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<String, String> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|e| format!("hmac init failed: {e}"))?;
    mac.update(data);
    let result = mac.finalize();
    Ok(hex::encode(result.into_bytes()))
}

/// Verify HMAC-SHA256 of data using key against expected hex digest.
pub fn verify_hmac(key: &[u8], data: &[u8], expected_hex: &str) -> Result<bool, String> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|e| format!("hmac init failed: {e}"))?;
    mac.update(data);
    let expected_bytes = hex::decode(expected_hex)
        .map_err(|e| format!("invalid hex in expected hmac: {e}"))?;
    Ok(mac.verify_slice(&expected_bytes).is_ok())
}

/// Derive a 32-byte key from a pre-shared key and salt using SHA-256.
pub fn derive_key(psk: &[u8], salt: &[u8]) -> [u8; KEY_LEN] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(psk);
    hasher.update(salt);
    let result = hasher.finalize();
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&result);
    key
}

/// Generate a cryptographically random 32-byte key.
pub fn generate_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut key);
    key
}

/// Generate a random challenge string (32 hex-encoded bytes).
pub fn generate_challenge() -> String {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = generate_key();
        let plaintext = b"hello world, this is a test message";
        let encrypted = encrypt(&key, plaintext).unwrap();
        let decrypted = decrypt(&key, &encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn different_nonces_produce_different_ciphertexts() {
        let key = generate_key();
        let plaintext = b"same message";
        let enc1 = encrypt(&key, plaintext).unwrap();
        let enc2 = encrypt(&key, plaintext).unwrap();
        assert_ne!(enc1, enc2);
    }

    #[test]
    fn wrong_key_fails_decryption() {
        let key1 = generate_key();
        let key2 = generate_key();
        let encrypted = encrypt(&key1, b"secret").unwrap();
        assert!(decrypt(&key2, &encrypted).is_err());
    }

    #[test]
    fn hmac_roundtrip() {
        let key = b"shared-secret-key";
        let data = b"some data to authenticate";
        let digest = hmac_sha256(key, data).unwrap();
        assert!(verify_hmac(key, data, &digest).unwrap());
    }

    #[test]
    fn hmac_wrong_key_fails() {
        let key1 = b"key-one";
        let key2 = b"key-two";
        let data = b"some data";
        let digest = hmac_sha256(key1, data).unwrap();
        assert!(!verify_hmac(key2, data, &digest).unwrap());
    }

    #[test]
    fn derive_key_deterministic() {
        let k1 = derive_key(b"psk", b"salt");
        let k2 = derive_key(b"psk", b"salt");
        assert_eq!(k1, k2);
    }

    #[test]
    fn derive_key_different_salt() {
        let k1 = derive_key(b"psk", b"salt1");
        let k2 = derive_key(b"psk", b"salt2");
        assert_ne!(k1, k2);
    }

    #[test]
    fn challenge_is_hex() {
        let c = generate_challenge();
        assert_eq!(c.len(), 64);
        assert!(c.chars().all(|ch| ch.is_ascii_hexdigit()));
    }
}

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::DEFAULT_RELAY_URL;

pub const PBKDF2_ITERATIONS: u32 = 100_000;
const PAIRING_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub iv: String,
    pub ct: String,
}

pub fn generate_pairing_code() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    let mut chars = [b'A'; 8];
    for (idx, b) in bytes.iter().enumerate() {
        chars[idx] = PAIRING_ALPHABET[(*b as usize) % PAIRING_ALPHABET.len()];
    }
    let part1 = std::str::from_utf8(&chars[..4]).unwrap_or("SHRD");
    let part2 = std::str::from_utf8(&chars[4..]).unwrap_or("LOCK");
    format!("SHARD-{part1}-{part2}")
}

pub fn normalize_pairing_code(code: &str) -> String {
    code.trim().to_ascii_uppercase()
}

pub fn derive_room_id(pairing_code: &str) -> String {
    let normalized = normalize_pairing_code(pairing_code);
    let mut hasher = Sha256::new();
    hasher.update(b"shardlock:room:v1:");
    hasher.update(normalized.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn derive_remote_key(pairing_code: &str, pin: &str) -> [u8; 32] {
    let normalized = normalize_pairing_code(pairing_code);
    let room_id = derive_room_id(&normalized);
    let password = format!("{normalized}:{}", pin.trim());
    let salt = format!("shardlock:e2ee:v1:{room_id}");

    let mut key = [0u8; 32];
    let _ = pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        salt.as_bytes(),
        PBKDF2_ITERATIONS,
        &mut key,
    );
    key
}

pub fn encrypt_envelope(key: &[u8; 32], plaintext: &[u8]) -> Result<EncryptedEnvelope, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("Invalid AES key: {e}"))?;
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let nonce = Nonce::from_slice(&iv);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| "AES-GCM encryption failed".to_string())?;

    Ok(EncryptedEnvelope {
        v: 1,
        iv: BASE64.encode(iv),
        ct: BASE64.encode(ciphertext),
    })
}

pub fn decrypt_envelope(key: &[u8; 32], env: &EncryptedEnvelope) -> Result<Vec<u8>, String> {
    if env.v != 1 {
        return Err("Unsupported envelope version".to_string());
    }
    let iv_bytes = BASE64
        .decode(env.iv.trim())
        .map_err(|_| "Invalid base64 IV".to_string())?;
    if iv_bytes.len() != 12 {
        return Err("Invalid IV length".to_string());
    }
    let ct_bytes = BASE64
        .decode(env.ct.trim())
        .map_err(|_| "Invalid base64 ciphertext".to_string())?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("Invalid AES key: {e}"))?;
    let nonce = Nonce::from_slice(&iv_bytes);
    cipher
        .decrypt(nonce, ct_bytes.as_ref())
        .map_err(|_| "Authentication or decryption failed".to_string())
}

/// Builds the QR URL with pairing parameters placed strictly inside `#` hash fragments
/// so they are never sent to the static web host in HTTP requests.
pub fn build_remote_qr_url(remote_web_url: &str, pairing_code: &str, relay_url: &str) -> String {
    let base = remote_web_url
        .split('#')
        .next()
        .unwrap_or(remote_web_url)
        .trim();
    let normalized = normalize_pairing_code(pairing_code);
    let relay_trimmed = relay_url.trim().trim_end_matches('/');
    if !relay_trimmed.is_empty() && relay_trimmed != DEFAULT_RELAY_URL {
        format!("{base}#code={normalized}&relay={relay_trimmed}")
    } else {
        format!("{base}#code={normalized}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_format_and_room_id_determinism() {
        let code = generate_pairing_code();
        assert_eq!(code.len(), 15);
        assert!(code.starts_with("SHARD-"));
        assert_eq!(code.chars().nth(10), Some('-'));

        let r1 = derive_room_id(&code);
        let r2 = derive_room_id(&format!("  {} ", code.to_lowercase()));
        assert_eq!(r1.len(), 64);
        assert_eq!(r1, r2);
    }

    #[test]
    fn aes_gcm_pbkdf2_round_trip_and_tamper_rejection() {
        let code = "SHARD-7K4M-9P2X";
        let key = derive_remote_key(code, "0000");
        let key_again = derive_remote_key("shard-7k4m-9p2x", "0000");
        assert_eq!(key, key_again);

        let plaintext = br#"{"id":"1","cmd":"ping"}"#;
        let env = encrypt_envelope(&key, plaintext).expect("encrypt");
        let dec = decrypt_envelope(&key, &env).expect("decrypt");
        assert_eq!(dec, plaintext);

        let wrong_key = derive_remote_key(code, "9999");
        assert!(decrypt_envelope(&wrong_key, &env).is_err());

        let mut tampered = env.clone();
        let replacement = if tampered.ct.starts_with('A') { 'B' } else { 'A' };
        tampered.ct = format!("{replacement}{}", &tampered.ct[1..]);
        assert!(decrypt_envelope(&key, &tampered).is_err());
    }

    #[test]
    fn qr_url_places_code_only_in_hash_fragment() {
        let url_default = build_remote_qr_url(
            "https://nullsh4ard.github.io/shardlock/",
            "shard-ab12-cd34",
            DEFAULT_RELAY_URL,
        );
        assert_eq!(
            url_default,
            "https://nullsh4ard.github.io/shardlock/#code=SHARD-AB12-CD34"
        );
        assert!(!url_default.contains('?'));

        let url_custom = build_remote_qr_url(
            "https://example.com/remote",
            "SHARD-AB12-CD34",
            "wss://my-relay.workers.dev/",
        );
        assert_eq!(
            url_custom,
            "https://example.com/remote#code=SHARD-AB12-CD34&relay=wss://my-relay.workers.dev"
        );
    }
}

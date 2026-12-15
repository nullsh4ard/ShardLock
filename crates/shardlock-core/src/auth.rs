use std::time::{Duration, Instant};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

use crate::error::CoreError;
use crate::models::PinVerifyResult;

pub const MAX_PIN_ATTEMPTS: u32 = 5;
pub const LOCKOUT_DURATION_SECS: u64 = 300;

/// Validates that a PIN consists of 4 to 12 ASCII digits.
pub fn validate_pin_format(pin: &str) -> bool {
    let len = pin.len();
    (4..=12).contains(&len) && pin.bytes().all(|b| b.is_ascii_digit())
}

/// Hashes a PIN using Argon2id with a cryptographically random salt.
pub fn hash_pin(pin: &str) -> Result<String, CoreError> {
    if !validate_pin_format(pin) {
        return Err(CoreError::Crypto(
            "PIN must contain 4 to 12 digits".to_string(),
        ));
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(pin.as_bytes(), &salt)
        .map_err(|e| CoreError::Crypto(format!("Argon2id hashing failed: {e}")))?;
    Ok(hash.to_string())
}

/// Verifies a plaintext PIN against an Argon2id PHC hash string.
pub fn verify_pin_hash(pin: &str, phc_hash: &str) -> Result<bool, CoreError> {
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| CoreError::Crypto(format!("Invalid PHC hash: {e}")))?;
    match Argon2::default().verify_password(pin.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(CoreError::Crypto(format!("PIN verification error: {e}"))),
    }
}

/// Monotonic rate limiter locking PIN attempts for 5 minutes after 5 failures.
#[derive(Debug)]
pub struct PinRateLimiter {
    failed_attempts: u32,
    locked_until: Option<Instant>,
}

impl Default for PinRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl PinRateLimiter {
    pub fn new() -> Self {
        Self {
            failed_attempts: 0,
            locked_until: None,
        }
    }

    /// Returns remaining lockout seconds if currently rate-limited.
    pub fn check_locked(&mut self) -> Option<u64> {
        if let Some(until) = self.locked_until {
            let now = Instant::now();
            if now < until {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return Some(remaining);
            }
            // Lockout window elapsed; reset counter.
            self.locked_until = None;
            self.failed_attempts = 0;
        }
        None
    }

    /// Evaluates a PIN attempt against the stored Argon2id hash while enforcing rate limits.
    pub fn verify(&mut self, pin: &str, phc_hash: &str) -> Result<PinVerifyResult, CoreError> {
        if let Some(secs) = self.check_locked() {
            return Ok(PinVerifyResult {
                valid: false,
                remaining_attempts: 0,
                locked_until_secs: Some(secs),
            });
        }

        if verify_pin_hash(pin, phc_hash)? {
            self.failed_attempts = 0;
            self.locked_until = None;
            return Ok(PinVerifyResult {
                valid: true,
                remaining_attempts: MAX_PIN_ATTEMPTS,
                locked_until_secs: None,
            });
        }

        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= MAX_PIN_ATTEMPTS {
            let lock_until = Instant::now() + Duration::from_secs(LOCKOUT_DURATION_SECS);
            self.locked_until = Some(lock_until);
            return Ok(PinVerifyResult {
                valid: false,
                remaining_attempts: 0,
                locked_until_secs: Some(LOCKOUT_DURATION_SECS),
            });
        }

        Ok(PinVerifyResult {
            valid: false,
            remaining_attempts: MAX_PIN_ATTEMPTS - self.failed_attempts,
            locked_until_secs: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_PIN;

    #[test]
    fn default_pin_hashes_and_verifies() {
        let hash = hash_pin(DEFAULT_PIN).expect("hash default pin");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_pin_hash(DEFAULT_PIN, &hash).expect("verify ok"));
        assert!(!verify_pin_hash("9999", &hash).expect("verify wrong"));
    }

    #[test]
    fn change_pin_validates_format() {
        assert!(validate_pin_format("0000"));
        assert!(validate_pin_format("1234"));
        assert!(!validate_pin_format("123"));
        assert!(!validate_pin_format("12ab"));
    }

    #[test]
    fn rate_limiter_locks_after_five_failures() {
        let hash = hash_pin(DEFAULT_PIN).expect("hash");
        let mut limiter = PinRateLimiter::new();

        for i in 1..MAX_PIN_ATTEMPTS {
            let res = limiter.verify("999999", &hash).expect("verify");
            assert!(!res.valid);
            assert_eq!(res.remaining_attempts, MAX_PIN_ATTEMPTS - i);
            assert!(res.locked_until_secs.is_none());
        }

        let locked = limiter.verify("999999", &hash).expect("verify 5th");
        assert!(!locked.valid);
        assert_eq!(locked.remaining_attempts, 0);
        assert_eq!(locked.locked_until_secs, Some(LOCKOUT_DURATION_SECS));

        // Even the correct PIN is rejected while locked out.
        let blocked_even_valid = limiter.verify(DEFAULT_PIN, &hash).expect("verify locked");
        assert!(!blocked_even_valid.valid);
        assert!(blocked_even_valid.locked_until_secs.is_some());
    }
}

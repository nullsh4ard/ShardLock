use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("Invalid PIN provided")]
    InvalidPin,

    #[error("Too many failed PIN attempts; locked for {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },

    #[error("Requested entity not found: {0}")]
    NotFound(String),

    #[error("IPC protocol error: {0}")]
    Protocol(String),
}

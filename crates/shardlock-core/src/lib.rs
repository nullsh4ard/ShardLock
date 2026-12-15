pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod ipc;
pub mod models;
pub mod remote_crypto;
pub mod time_integrity;

pub const APP_NAME: &str = "ShardLock";
pub const ORG_NAME: &str = "NullShard";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const INSTALL_DIR: &str = r"C:\Program Files\NullShard\ShardLock";
pub const UPDATER_DIR: &str = r"C:\Program Files\NullShard\ShardLock Updater";
pub const DATA_DIR: &str = r"C:\ProgramData\NullShard\ShardLock";
pub const IPC_PIPE_NAME: &str = r"\\.\pipe\ShardLockIPC";
pub const WEB_PORT: u16 = 8443;
pub const DEFAULT_PIN: &str = "0000";
pub const GITHUB_REPO_URL: &str = "https://github.com/nullsh4ard/shardlock";
pub const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/nullsh4ard/shardlock/releases/latest";
pub const GITHUB_RELEASES_LIST_API_URL: &str =
    "https://api.github.com/repos/nullsh4ard/shardlock/releases?per_page=10";
pub const DEFAULT_RELAY_URL: &str = "wss://shardlock-relay.shardlock.workers.dev";
pub const DEFAULT_REMOTE_WEB_URL: &str = "https://nullsh4ard.github.io/shardlock/";
